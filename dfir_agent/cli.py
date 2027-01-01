"""dfir-agent command line interface."""
from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from . import __version__
from .agent import ask_question
from .config import Config
from .db import CaseDB
from .pipeline import analyze_case, case_paths, create_or_open_case
from .report import assemble_and_write_report, write_case_exports
from .tools import CaseContext, ToolRegistry
from .utils import human_size, slugify, truncate, utc_now


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _quiet_log(_msg: str) -> None:
    return None


def _apply_common_overrides(args: argparse.Namespace) -> dict[str, Any]:
    overrides: dict[str, Any] = {}
    for attr in ("model", "base_url", "reasoning_effort", "vol_profile", "vol_timeout", "max_steps", "max_disk_files", "max_extract_bytes"):
        val = getattr(args, attr, None)
        if val is not None:
            overrides[attr] = val
    return overrides


def _resolve_case_dir(args: argparse.Namespace, cfg: Config, evidence: list[str]) -> tuple[Path, str | None]:
    if getattr(args, "case_dir", None):
        root = Path(args.case_dir).expanduser().resolve()
        return root, getattr(args, "case", None) or root.name
    cases_root = Path(cfg.home) / "cases"
    if getattr(args, "case", None):
        slug = slugify(args.case, fallback="case")
        return (cases_root / slug).resolve(), args.case
    stamp = time.strftime("%Y%m%d-%H%M%S")
    base = Path(evidence[0]).stem if evidence else "case"
    name = f"{base} {stamp}"
    return (cases_root / f"{slugify(base)}-{stamp}").resolve(), name


def _print_summary(case_dir: Path, db: CaseDB, report_path: Path, agent: dict[str, Any] | None = None) -> None:
    findings = db.list_findings()
    active = [f for f in findings if f["status"] != "dismissed"]
    dismissed = [f for f in findings if f["status"] == "dismissed"]
    print("")
    print(f"Case directory : {case_dir}")
    print(f"Report         : {report_path}")
    ev_parts = []
    for ev in db.list_evidence():
        ev_parts.append(f"#{ev['id']} {ev['kind']} [{ev['status']}]")
    print(f"Evidence       : {', '.join(ev_parts) if ev_parts else 'none'}")
    counts = db.counts_summary()
    print(
        "Parsed         : "
        f"{counts['evtx_records']} EVTX records, {counts['memory_processes']} processes, {counts['memory_connections']} connections, "
        f"{counts['memory_malfind']} malfind, {counts['disk_files']} disk files, {counts['registry_entries']} registry values, {counts['iocs']} IOCs"
    )
    sev_counts: dict[str, int] = {}
    for f in active:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    sev_txt = ", ".join(f"{k} {sev_counts[k]}" for k in ("critical", "high", "medium", "low", "info") if sev_counts.get(k))
    print(f"Findings       : {len(active)} active" + (f" ({sev_txt})" if sev_txt else "") + (f", {len(dismissed)} dismissed" if dismissed else ""))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in sorted(active, key=lambda x: (order.get(x["severity"], 9), x["id"]))[:12]:
        print(f"  [F-{f['id']}] {f['severity'].upper():8s} {f['confidence']:6s} {f['status']:9s} {truncate(f['title'], 100)}")
    if len(active) > 12:
        print(f"  … and {len(active) - 12} more in the report")
    if agent:
        if not agent.get("ran"):
            print(f"AI analyst     : not run ({truncate(agent.get('error') or 'disabled', 160)})")
        elif agent.get("error"):
            print(f"AI analyst     : ran with errors ({truncate(agent.get('error'), 160)})")
        else:
            usage = agent.get("usage") or {}
            cost = f"${usage.get('cost', 0):.4f}" if usage.get("cost_known") else "cost n/a"
            print(
                f"AI analyst     : {agent.get('model')} — {agent.get('steps')} steps, {usage.get('tool_calls', 0)} tool calls, "
                f"{usage.get('total_tokens', 0)} tokens, {cost}"
            )
            if agent.get("missing_sections"):
                print(f"                 missing sections auto-filled: {', '.join(agent['missing_sections'])}")
    print("")


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------
def cmd_analyze(args: argparse.Namespace) -> int:
    cfg = Config.load(**_apply_common_overrides(args))
    log = _quiet_log if args.quiet else _log
    evidence = list(args.evidence or [])
    if args.case_dir and not evidence:
        # Allow re-running an existing case (e.g. LLM-only pass after a --no-llm run).
        case_dir = Path(args.case_dir).expanduser().resolve()
        if not (case_dir / "case.db").exists():
            print("error: --case-dir has no existing case.db and no evidence paths were provided", file=sys.stderr)
            return 2
    case_dir, case_name = _resolve_case_dir(args, cfg, evidence)
    use_llm = not args.no_llm
    log(f"Case directory: {case_dir}")
    if use_llm and not cfg.api_key:
        log("! No API key found — running deterministic analysis only (equivalent to --no-llm).")
        use_llm = False
    try:
        summary = analyze_case(
            case_dir, evidence, cfg=cfg, case_name=case_name, kind_override=args.kind, use_llm=use_llm, log=log,
        )
    except Exception as exc:
        print(f"error: analysis failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        if args.debug:
            raise
        return 1
    # Re-open briefly for summary output.
    with CaseDB(case_paths(case_dir)["db"]) as db:
        _print_summary(case_dir, db, Path(summary["report"]), summary.get("agent"))
    return 0


def cmd_ask(args: argparse.Namespace) -> int:
    case_dir = Path(args.case).expanduser().resolve()
    paths = case_paths(case_dir)
    if not paths["db"].exists():
        print(f"error: case database not found at {paths['db']}", file=sys.stderr)
        return 2
    cfg = Config.load(**_apply_common_overrides(args))
    log = _quiet_log if args.quiet else _log
    with CaseDB(paths["db"]) as db:
        result = ask_question(db, cfg, paths, " ".join(args.question), log=log, max_steps=args.max_steps)
    if result.get("answer"):
        print(result["answer"])
        if result.get("error"):
            print(f"\n[note: {result['error']}]", file=sys.stderr)
        return 0
    print(f"error: {result.get('error') or 'no answer produced'}", file=sys.stderr)
    return 1


def cmd_status(args: argparse.Namespace) -> int:
    case_dir = Path(args.case).expanduser().resolve()
    paths = case_paths(case_dir)
    if not paths["db"].exists():
        print(f"error: case database not found at {paths['db']}", file=sys.stderr)
        return 2
    with CaseDB(paths["db"]) as db:
        case = db.get_case()
        steps = db.conn.execute("SELECT COUNT(*) c, COALESCE(SUM(prompt_tokens),0) p, COALESCE(SUM(completion_tokens),0) c2, COALESCE(SUM(cost),0) cost FROM agent_steps WHERE kind LIKE 'llm%'").fetchone()
        tool_calls = db.conn.execute("SELECT COUNT(*) FROM agent_steps WHERE kind = 'tool'").fetchone()[0]
        data = {
            "case_dir": str(case_dir),
            "case": case,
            "evidence": [
                {"id": e["id"], "file": Path(e["path"]).name, "kind": e["kind"], "subtype": e.get("subtype"), "status": e["status"], "size": e["size"], "sha256": e["sha256"], "error": e.get("error")}
                for e in db.list_evidence()
            ],
            "counts": db.counts_summary(),
            "findings": [{"ref": f"F-{f['id']}", "title": f["title"], "severity": f["severity"], "confidence": f["confidence"], "status": f["status"], "source": f["source"]} for f in db.list_findings()],
            "agent": {"llm_calls": steps["c"], "tool_calls": tool_calls, "prompt_tokens": steps["p"], "completion_tokens": steps["c2"], "cost": steps["cost"]},
            "reports": {name: (case_dir / name).exists() for name in ("report.md", "findings.json", "iocs.json", "timeline.csv", "case_manifest.json")},
        }
        if args.json:
            print(json.dumps(data, indent=2, ensure_ascii=False, default=str))
        else:
            print(f"Case: {case.get('name')}  [status: {case.get('status')}]")
            print(f"Directory: {case_dir}")
            print(f"Counts: {json.dumps(data['counts'])}")
            print("Evidence:")
            for e in data["evidence"]:
                print(f"  #{e['id']} {e['kind']}/{e['subtype'] or '-'} [{e['status']}] {e['file']} ({human_size(e['size'])}) sha256={e['sha256'][:16]}…" + (f" error={truncate(e['error'], 120)}" if e.get("error") else ""))
            active = [f for f in data["findings"] if f["status"] != "dismissed"]
            dismissed = len(data["findings"]) - len(active)
            print(f"Findings: {len(active)} active, {dismissed} dismissed")
            for f in data["findings"]:
                print(f"  [{f['ref']}] {f['severity']}/{f['confidence']}/{f['status']} {f['title']}")
            print(f"Agent: {steps['c']} LLM calls, {tool_calls} tool calls, {steps['p']} prompt / {steps['c2']} completion tokens, cost {steps['cost'] or 0:.4f}")
            print(f"Reports: {', '.join(k for k, ok in data['reports'].items() if ok) or 'none'}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    case_dir = Path(args.case).expanduser().resolve()
    paths = case_paths(case_dir)
    if not paths["db"].exists():
        print(f"error: case database not found at {paths['db']}", file=sys.stderr)
        return 2
    cfg = Config.load(**_apply_common_overrides(args))
    with CaseDB(paths["db"]) as db:
        case = db.get_case()
        existing = case.get("agent_report")
        if existing and not args.deterministic:
            from .agent import _missing_sections

            agent_result: dict[str, Any] = {
                "ran": True, "final_report": existing, "missing_sections": _missing_sections(existing),
            }
        else:
            agent_result = {"ran": False, "error": "regenerated deterministically"}
        report_paths = assemble_and_write_report(db, paths, cfg, agent_result=agent_result)
        exports = write_case_exports(db, paths, cfg, agent_result=agent_result)
    print(f"Report written: {report_paths['report']}")
    print(f"Manifest: {exports['manifest']}")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    cfg = Config.load(**_apply_common_overrides(args))
    from .parsers.memory_parser import locate_volatility

    modules = {
        "python-evtx": "Evtx", "lxml": "lxml", "volatility3": "volatility3", "pyewf": "pyewf", "regipy": "regipy",
    }
    checks: dict[str, Any] = {"python": sys.version.split()[0], "modules": {}, "binaries": {}, "config": cfg.redacted(), "ok": True}
    for label, mod in modules.items():
        ok = importlib.util.find_spec(mod) is not None
        checks["modules"][label] = ok
        if not ok and label in {"python-evtx", "lxml", "volatility3", "regipy"}:
            checks["ok"] = False
    for binary in ("mmls", "fsstat", "fls", "icat", "strings"):
        path = shutil.which(binary)
        checks["binaries"][binary] = path
        if not path and binary != "strings":
            checks["ok"] = False
    vol_path = locate_volatility()
    checks["binaries"]["vol"] = vol_path
    if not vol_path:
        checks["ok"] = False
    checks["api_key_present"] = bool(cfg.api_key)
    checks["api_key_source"] = cfg.api_key_source
    if args.check_api:
        if not cfg.api_key:
            checks["api_check"] = {"ok": False, "error": "no API key configured"}
            checks["ok"] = False
        else:
            try:
                from .llm import LLMClient, LLMError

                checks["api_check"] = LLMClient(cfg).check_connection()
            except Exception as exc:
                checks["api_check"] = {"ok": False, "error": str(exc)}
                checks["ok"] = False
    if args.json:
        print(json.dumps(checks, indent=2, default=str))
    else:
        print(f"dfir-agent {__version__} — environment check")
        print(f"Python {checks['python']}  |  overall: {'OK' if checks['ok'] else 'ATTENTION NEEDED'}")
        print("\nPython modules:")
        for k, v in checks["modules"].items():
            print(f"  [{'OK' if v else 'MISSING'}] {k}")
        print("\nBinaries:")
        for k, v in checks["binaries"].items():
            print(f"  [{'OK' if v else 'MISSING'}] {k}: {v or '-'}")
        print("\nLLM configuration:")
        print(f"  model      : {cfg.model}")
        print(f"  base URL   : {cfg.base_url}")
        print(f"  reasoning  : {cfg.reasoning_effort}")
        print(f"  API key    : {'configured' if cfg.api_key else 'NOT FOUND'} (source: {cfg.api_key_source or '-'})")
        if args.check_api:
            ac = checks.get("api_check") or {}
            if ac.get("ok"):
                print(f"  API check  : OK — model={ac.get('model')} latency={ac.get('latency_ms')}ms reply={ac.get('content')!r}")
            else:
                print(f"  API check  : FAILED — {ac.get('error')}")
        print("\nNotes:")
        print("  - Volatility 3 may download Windows/Linux symbol tables on first use (needs network + ~/.cache/volatility3) unless DFIR_VOL_OFFLINE=1.")
        print("  - E01/EWF images use pyewf (bundled modern libewf); raw EWF cache is deleted after extraction unless DFIR_EWF_KEEP_CACHE=1.")
    return 0 if checks["ok"] or args.json else 1


def cmd_serve(args: argparse.Namespace) -> int:
    from .web_server import run_server

    return run_server(args)


def cmd_tools(args: argparse.Namespace) -> int:
    cfg = Config.load()
    dummy = CaseDB(":memory:")
    try:
        reg = ToolRegistry(CaseContext(case_dir=Path("."), db=dummy, cfg=cfg))
        if args.json:
            print(json.dumps(reg.schemas, indent=2))
        else:
            for schema in reg.schemas:
                fn = schema["function"]
                print(f"{fn['name']}\n  {fn['description']}\n")
    finally:
        dummy.close()
    return 0


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dfir-agent",
        description="AI-assisted DFIR agent for Windows EVTX, memory (.raw/.mem) and disk (.E01/.dd) evidence — powered by DeepSeek V4.1 Flash.",
    )
    p.add_argument("--version", action="version", version=f"dfir-agent {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def add_llm_flags(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--model", help="LLM model (default: DFIR_MODEL or deepseek-v4.1-flash)")
        sp.add_argument("--base-url", help="OpenAI-compatible base URL (default: DFIR_BASE_URL)")
        sp.add_argument("--reasoning-effort", choices=["low", "medium", "high", "max"], help="Reasoning effort passed to the model")
        sp.add_argument("--max-steps", type=int, help="Maximum agent tool-calling steps")

    # analyze
    sp = sub.add_parser("analyze", help="Ingest, parse, investigate and report on evidence files")
    sp.add_argument("evidence", nargs="*", help="Evidence files or directories: .evtx, .raw/.mem, .E01/.dd")
    sp.add_argument("--case-dir", help="Case output directory (created if missing; resumed if present)")
    sp.add_argument("--case", help="Case name (also used for the directory under ~/.dfir-agent/cases when --case-dir is omitted)")
    sp.add_argument("--kind", choices=["auto", "evtx", "memory", "disk"], default="auto", help="Force evidence kind (use 'disk' for raw disk .raw images)")
    sp.add_argument("--no-llm", action="store_true", help="Deterministic analysis only; do not call the LLM")
    sp.add_argument("--vol-profile", choices=["quick", "standard", "full"], help="Volatility 3 plugin profile (default: standard)")
    sp.add_argument("--vol-timeout", type=int, help="Per-plugin Volatility timeout in seconds")
    sp.add_argument("--max-disk-files", type=int, help="Maximum filesystem entries to enumerate")
    sp.add_argument("--max-extract-bytes", type=int, help="Total bytes budget for extracting high-value files from disk images")
    sp.add_argument("--quiet", action="store_true", help="Suppress progress logs on stderr")
    sp.add_argument("--debug", action="store_true", help="Show Python traceback on fatal error")
    add_llm_flags(sp)
    sp.set_defaults(func=cmd_analyze)

    # ask
    sp = sub.add_parser("ask", help="Ask a follow-up question about an analyzed case")
    sp.add_argument("case", help="Case directory (containing case.db)")
    sp.add_argument("question", nargs="+", help="Question for the DFIR agent")
    sp.add_argument("--quiet", action="store_true")
    add_llm_flags(sp)
    sp.set_defaults(func=cmd_ask)

    # status
    sp = sub.add_parser("status", help="Show case status, evidence, findings and agent usage")
    sp.add_argument("case", help="Case directory")
    sp.add_argument("--json", action="store_true", help="Emit JSON")
    sp.set_defaults(func=cmd_status)

    # report
    sp = sub.add_parser("report", help="Re-assemble report.md and exports from an existing case database")
    sp.add_argument("case", help="Case directory")
    sp.add_argument("--deterministic", action="store_true", help="Ignore saved AI narrative and regenerate deterministic report")
    add_llm_flags(sp)
    sp.set_defaults(func=cmd_report)

    # doctor
    sp = sub.add_parser("doctor", help="Check dependencies, configuration and (optionally) API connectivity")
    sp.add_argument("--check-api", action="store_true", help="Make a tiny LLM request to verify the API key")
    sp.add_argument("--json", action="store_true")
    add_llm_flags(sp)
    sp.set_defaults(func=cmd_doctor)

    # tools
    sp = sub.add_parser("tools", help="List tools available to the LLM analyst")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_tools)

    # serve (web interface)
    sp = sub.add_parser("serve", help="Start the local web interface (dashboard, triage, report, ask)")
    sp.add_argument("--host", default="127.0.0.1", help="Bind address (default 127.0.0.1; WSL forwards localhost to Windows)")
    sp.add_argument("--port", type=int, default=8765, help="Port (default 8765; use 0 for an ephemeral port)")
    sp.add_argument("--cases-dir", help="Folder holding web-created cases (default: ~/.dfir-agent/cases)")
    sp.add_argument("--allow-remote", action="store_true", help="Allow binding a non-loopback address (no authentication!)")
    sp.add_argument("--open", action="store_true", help="Try to open the browser automatically")
    sp.add_argument("--quiet", action="store_true", help="Suppress HTTP access logs")
    sp.set_defaults(func=cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # Validate LLM flag choices that argparse doesn't constrain globally.
    if getattr(args, "reasoning_effort", None) and args.reasoning_effort not in {"low", "medium", "high", "max"}:
        parser.error("--reasoning-effort must be low, medium, high or max")
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
