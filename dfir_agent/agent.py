"""LLM investigation loop (DeepSeek V4.1 Flash) with tool calling and audit trail."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Callable

from .config import Config
from .db import CaseDB
from .llm import LLMClient, LLMError
from .prompts import QA_SYSTEM_PROMPT, SYSTEM_PROMPT, build_qa_message, build_triage_brief
from .tools import CaseContext, ToolRegistry
from .utils import json_dumps, truncate, utc_now, write_json

REQUIRED_SECTIONS = [
    ("Executive Summary", r"executive\s+summary"),
    ("Scope, Evidence & Reliability", r"scope.*(?:evidence|reliability)|evidence.*reliability"),
    ("Attack Narrative & Timeline", r"(?:attack|incident)\s+narrative|timeline"),
    ("Key Findings", r"key\s+findings|findings"),
    ("MITRE ATT&CK Mapping", r"mitre|att&ck"),
    ("Recommendations", r"recommendation"),
    ("Evidence Gaps & Limitations", r"gaps?|limitations?"),
]


def _usage_zero() -> dict[str, Any]:
    return {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cost": 0.0, "cost_known": False, "llm_calls": 0, "tool_calls": 0}


def _add_usage(total: dict[str, Any], usage: dict[str, Any]) -> None:
    total["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
    total["completion_tokens"] += int(usage.get("completion_tokens") or 0)
    total["total_tokens"] += int(usage.get("total_tokens") or 0)
    if usage.get("cost") is not None:
        total["cost"] += float(usage["cost"])
        total["cost_known"] = True
    total["llm_calls"] += 1


def _record_step(
    db: CaseDB,
    *,
    step: int,
    kind: str,
    tool_name: str | None = None,
    args: dict[str, Any] | None = None,
    result_preview: str | None = None,
    latency_ms: int | None = None,
    usage: dict[str, Any] | None = None,
) -> None:
    db.conn.execute(
        "INSERT INTO agent_steps (case_id, step, kind, tool_name, args_json, result_preview, latency_ms, prompt_tokens, completion_tokens, cost, created_at) "
        "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            step, kind, tool_name,
            truncate(json_dumps(args or {}), 4000) if args is not None else None,
            truncate(result_preview or "", 4000),
            latency_ms,
            int((usage or {}).get("prompt_tokens") or 0) if usage else None,
            int((usage or {}).get("completion_tokens") or 0) if usage else None,
            usage.get("cost") if usage else None,
            utc_now(),
        ),
    )
    db.conn.commit()


def _parse_tool_args(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if isinstance(raw, dict):
        return raw, None
    if raw is None:
        return {}, None
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return {}, None
        try:
            parsed = json.loads(s)
        except ValueError as exc:
            return None, f"Arguments are not valid JSON ({exc}). Received: {truncate(s, 200)}"
        if not isinstance(parsed, dict):
            return None, "Arguments must be a JSON object"
        return parsed, None
    return None, "Arguments must be a JSON object"


def _run_loop(
    *,
    db: CaseDB,
    cfg: Config,
    registry: ToolRegistry,
    llm: LLMClient,
    messages: list[dict[str, Any]],
    log: Callable[[str], None],
    max_steps: int,
) -> dict[str, Any]:
    """Run the tool-calling loop until the model returns a final text answer."""
    usage_total = _usage_zero()
    started = time.monotonic()
    final_text: str | None = None
    error: str | None = None
    steps_used = 0
    finish_reason: str | None = None

    for step in range(1, max_steps + 1):
        steps_used = step
        log(f"Agent step {step}/{max_steps}: calling {cfg.model} …")
        call_started = time.monotonic()
        try:
            turn = llm.chat(messages, tools=registry.schemas, tool_choice="auto")
        except LLMError as exc:
            error = str(exc)
            _record_step(db, step=step, kind="llm_error", result_preview=error)
            log(f"  ! LLM error: {truncate(error, 300)}")
            break
        latency = int((time.monotonic() - call_started) * 1000)
        usage = turn.get("usage") or {}
        _add_usage(usage_total, usage)
        finish_reason = turn.get("finish_reason")
        tool_calls = turn.get("tool_calls") or []
        content = turn.get("content")
        reasoning = turn.get("reasoning_content")
        preview = (content or reasoning or "")
        if tool_calls:
            preview = "tool calls: " + ", ".join(str(tc.get("function", {}).get("name")) for tc in tool_calls) + (" | " + preview if preview else "")
        _record_step(
            db, step=step, kind="llm", result_preview=preview, latency_ms=latency,
            usage={"prompt_tokens": usage.get("prompt_tokens"), "completion_tokens": usage.get("completion_tokens"), "cost": usage.get("cost")},
        )
        log(f"  ← {truncate(preview, 220) or '(empty)'} [{latency} ms]")

        if not tool_calls:
            final_text = (content or "").strip()
            if not final_text and reasoning:
                final_text = str(reasoning).strip()
            if final_text:
                final_msg: dict[str, Any] = {"role": "assistant", "content": content or final_text}
                if reasoning:
                    final_msg["reasoning_content"] = reasoning
                messages.append(final_msg)
                break
            # Empty response: nudge once and continue.
            messages.append({"role": "assistant", "content": ""})
            messages.append({"role": "user", "content": "Your previous response was empty. Continue the investigation or provide the final answer now."})
            continue

        assistant_msg: dict[str, Any] = {"role": "assistant", "content": content, "tool_calls": tool_calls}
        if reasoning:
            assistant_msg["reasoning_content"] = reasoning
        messages.append(assistant_msg)

        for tc in tool_calls:
            usage_total["tool_calls"] += 1
            tc_id = tc.get("id") or f"call_{step}_{usage_total['tool_calls']}"
            fn = tc.get("function") or {}
            name = str(fn.get("name") or "")
            args, parse_err = _parse_tool_args(fn.get("arguments"))
            if parse_err:
                result_text = json_dumps({"error": parse_err})
                tool_ok = False
                elapsed = 0
                log(f"  ! tool {name}: invalid arguments")
            else:
                outcome = registry.execute(name, args)
                result_text = outcome["text"]
                elapsed = outcome["elapsed_ms"]
                tool_ok = "error" not in outcome["payload"]
                log(f"  → tool {name}({truncate(json_dumps(args), 140)}) [{elapsed} ms] {'ok' if tool_ok else 'error: ' + truncate(result_text, 200)}")
            _record_step(
                db, step=step, kind="tool", tool_name=name, args=args if args is not None else {"_raw": str(fn.get("arguments"))[:500]},
                result_preview=result_text, latency_ms=elapsed,
            )
            messages.append({"role": "tool", "tool_call_id": tc_id, "name": name, "content": result_text})
        continue

    if not final_text and not error:
        # Force a final answer without further tool calls.
        log("Step budget reached; requesting final answer without further tool calls …")
        messages.append({
            "role": "user",
            "content": "The investigation step budget is exhausted. Do not call any tools. Using only the evidence already gathered in this conversation, produce the final report/answer now and clearly list any remaining gaps or unresolved questions.",
        })
        try:
            turn = llm.chat(messages, tools=None, max_tokens=cfg.max_tokens)
            usage = turn.get("usage") or {}
            _add_usage(usage_total, usage)
            final_text = ((turn.get("content") or turn.get("reasoning_content") or "")).strip()
            finish_reason = turn.get("finish_reason")
            _record_step(db, step=max_steps + 1, kind="llm_forced_final", result_preview=final_text, usage={"prompt_tokens": usage.get("prompt_tokens"), "completion_tokens": usage.get("completion_tokens"), "cost": usage.get("cost")})
        except LLMError as exc:
            error = str(exc)
            _record_step(db, step=max_steps + 1, kind="llm_error", result_preview=error)

    if not final_text and not error:
        error = "The model did not produce a final report"
    return {
        "final_text": final_text,
        "error": error,
        "steps": steps_used,
        "finish_reason": finish_reason,
        "usage": usage_total,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "messages": messages,
    }


def _missing_sections(text: str) -> list[str]:
    missing: list[str] = []
    headings = [ln.strip() for ln in text.splitlines() if re.match(r"^#{1,4}\s+", ln.strip())]
    heading_blob = " || ".join(headings).lower()
    for label, pattern in REQUIRED_SECTIONS:
        if not re.search(pattern, heading_blob):
            missing.append(label)
    return missing


def _strip_code_fence(text: str) -> str:
    s = text.strip()
    if s.startswith("```"):
        s = re.sub(r"^```[a-zA-Z0-9_-]*\s*\n", "", s)
        if s.rstrip().endswith("```"):
            s = s.rstrip()[:-3].rstrip()
    return s.strip()


def run_agent(db: CaseDB, cfg: Config, paths: dict[str, Path], log: Callable[[str], None] = lambda _m: None) -> dict[str, Any]:
    """Run the full investigation agent on a parsed case.

    Falls back gracefully (returns ran=False + error) if no key or API failure,
    so the caller can still emit a deterministic report.
    """
    if not cfg.api_key:
        msg = (
            "No LLM API key found (DFIR_API_KEY / OPENCODE_API_KEY / OpenCode credential store / config file). "
            "Skipping LLM analysis; deterministic findings and report were still produced."
        )
        log(f"! {msg}")
        return {"ran": False, "error": msg, "usage": _usage_zero()}

    ctx = CaseContext(case_dir=paths["root"], db=db, cfg=cfg, paths=paths)
    registry = ToolRegistry(ctx)
    llm = LLMClient(cfg)
    log(f"Starting DFIR agent with {cfg.model} (key source: {cfg.api_key_source or 'n/a'}) …")
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": build_triage_brief(db)},
    ]
    result = _run_loop(db=db, cfg=cfg, registry=registry, llm=llm, messages=messages, log=log, max_steps=cfg.max_steps)
    final_text = _strip_code_fence(result["final_text"]) if result.get("final_text") else None
    missing = _missing_sections(final_text) if final_text else [label for label, _ in REQUIRED_SECTIONS]
    result_payload: dict[str, Any] = {
        "ran": True,
        "error": result.get("error"),
        "model": cfg.model,
        "base_url": cfg.base_url,
        "steps": result.get("steps"),
        "finish_reason": result.get("finish_reason"),
        "usage": result.get("usage"),
        "duration_ms": result.get("duration_ms"),
        "final_report": final_text,
        "missing_sections": missing,
        "completed_at": utc_now(),
    }
    transcript_path = paths["logs"] / "agent_transcript.json"
    write_json(
        transcript_path,
        {
            "model": cfg.model,
            "base_url": cfg.base_url,
            "started_at": utc_now(),
            "result": {k: v for k, v in result_payload.items() if k != "final_report"},
            "messages": result.get("messages"),
        },
    )
    result_payload["transcript_path"] = str(transcript_path)
    if final_text:
        db.update_case(agent_report=final_text, status="analyzed")
        (paths["root"] / "agent_report.md").write_text(final_text.rstrip() + "\n", encoding="utf-8")
        if missing:
            log(f"Agent report is missing recommended sections: {', '.join(missing)} (deterministic sections will be appended)")
    else:
        db.update_case(status="llm_failed")
        log(f"Agent did not produce a final report: {truncate(result.get('error') or 'unknown error', 300)}")
    usage = result.get("usage") or _usage_zero()
    cost_txt = f"${usage.get('cost', 0):.4f}" if usage.get("cost_known") else "cost n/a"
    log(f"Agent finished in {result.get('steps')} step(s), {usage.get('tool_calls')} tool call(s), {usage.get('total_tokens')} tokens, {cost_txt}")
    return result_payload


def ask_question(
    db: CaseDB,
    cfg: Config,
    paths: dict[str, Path],
    question: str,
    log: Callable[[str], None] = lambda _m: None,
    max_steps: int | None = None,
) -> dict[str, Any]:
    """Answer a follow-up analyst question against an existing case database."""
    if not cfg.api_key:
        return {"ran": False, "error": "No LLM API key configured.", "answer": None}
    ctx = CaseContext(case_dir=paths["root"], db=db, cfg=cfg, paths=paths)
    registry = ToolRegistry(ctx)
    llm = LLMClient(cfg)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": QA_SYSTEM_PROMPT},
        {"role": "user", "content": build_qa_message(db, question)},
    ]
    result = _run_loop(
        db=db, cfg=cfg, registry=registry, llm=llm, messages=messages, log=log,
        max_steps=max(4, min(max_steps or 12, cfg.max_steps)),
    )
    answer = _strip_code_fence(result["final_text"]) if result.get("final_text") else None
    transcript_path = paths["logs"] / f"ask_{int(time.time())}.json"
    write_json(
        transcript_path,
        {
            "question": question, "model": cfg.model, "asked_at": utc_now(),
            "result": {k: v for k, v in result.items() if k != "messages"}, "messages": result.get("messages"),
        },
    )
    usage = result.get("usage") or _usage_zero()
    return {
        "ran": True,
        "error": result.get("error"),
        "answer": answer,
        "steps": result.get("steps"),
        "usage": usage,
        "transcript_path": str(transcript_path),
    }
