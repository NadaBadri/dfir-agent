"""Minimal OpenAI-compatible chat-completions client for DeepSeek V4.1 Flash.

Talks directly to the OpenCode inference gateway (or any compatible endpoint)
using the API key resolved by :class:`dfir_agent.config.Config`. The key is
never logged, serialized into case files, or included in error messages.
"""
from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any

from . import __version__
from .config import Config
from .utils import truncate


class LLMError(RuntimeError):
    """Raised for configuration, transport or API-level failures."""

    def __init__(self, message: str, *, status: int | None = None, retryable: bool = False):
        super().__init__(message)
        self.status = status
        self.retryable = retryable


class LLMClient:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.base_url = (cfg.base_url or "").rstrip("/")
        self.model = cfg.model
        self.api_key = cfg.api_key

    # ------------------------------------------------------------------ utils
    def _scrub(self, text: str) -> str:
        if self.api_key:
            text = text.replace(self.api_key, "<redacted-key>")
        return text

    def _headers(self) -> dict[str, str]:
        if not self.api_key:
            raise LLMError(
                "No API key available. Set DFIR_API_KEY (or OPENCODE_API_KEY), sign in with OpenCode, "
                "or add api_key to ~/.config/dfir-agent/config.json. You can run with --no-llm for deterministic analysis."
            )
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"dfir-agent/{__version__}",
        }

    # ------------------------------------------------------------------ public
    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | None = "auto",
        max_tokens: int | None = None,
        temperature: float | None = None,
        reasoning_effort: str | None = None,
    ) -> dict[str, Any]:
        """POST /chat/completions and return a normalised assistant turn."""
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "max_tokens": int(max_tokens or self.cfg.max_tokens),
        }
        if temperature is not None:
            payload["temperature"] = float(temperature)
        elif self.cfg.temperature is not None:
            payload["temperature"] = float(self.cfg.temperature)
        if tools:
            payload["tools"] = tools
            if tool_choice:
                payload["tool_choice"] = tool_choice
        effort = reasoning_effort if reasoning_effort is not None else self.cfg.reasoning_effort
        if effort:
            payload["reasoning_effort"] = effort
        try:
            data = self._post_with_retries(payload)
        except LLMError as exc:
            # Some OpenAI-compatible servers reject the optional reasoning_effort field.
            if exc.status == 400 and "reasoning" in str(exc).lower() and "reasoning_effort" in payload:
                payload.pop("reasoning_effort", None)
                data = self._post_with_retries(payload)
            else:
                raise
        return self._normalize_response(data)

    def check_connection(self) -> dict[str, Any]:
        """Cheap connectivity test used by ``dfir-agent doctor --check-api``."""
        started = time.monotonic()
        turn = self.chat(
            [{"role": "user", "content": "Reply with exactly: OK"}],
            max_tokens=256,
            temperature=0,
            reasoning_effort="low",
        )
        return {
            "ok": True,
            "model": turn.get("model") or self.model,
            "content": truncate(turn.get("content") or "", 60),
            "latency_ms": int((time.monotonic() - started) * 1000),
            "usage": turn.get("usage") or {},
        }

    # --------------------------------------------------------------- transport
    def _post_with_retries(self, payload: dict[str, Any], attempts: int = 3) -> dict[str, Any]:
        url = f"{self.base_url}/chat/completions"
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = self._headers()
        last_error: LLMError | None = None
        for attempt in range(1, attempts + 1):
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.cfg.timeout) as resp:
                    raw = resp.read()
                try:
                    data = json.loads(raw.decode("utf-8", "replace"))
                except ValueError as exc:
                    raise LLMError(f"LLM endpoint returned non-JSON response: {truncate(raw[:300].decode('utf-8', 'replace'), 200)}") from exc
                if not isinstance(data, dict):
                    raise LLMError("LLM endpoint returned an unexpected JSON payload")
                return data
            except urllib.error.HTTPError as exc:
                try:
                    err_raw = exc.read().decode("utf-8", "replace")
                except Exception:
                    err_raw = ""
                err_text = self._scrub(truncate(err_raw, 600))
                retryable = exc.code in {408, 409, 429, 500, 502, 503, 504}
                msg = self._friendly_http_error(exc.code, err_text)
                last_error = LLMError(msg, status=exc.code, retryable=retryable)
                if not retryable or attempt >= attempts:
                    raise last_error from exc
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    delay = min(float(retry_after), 20.0) if retry_after else min(2.0 * attempt, 8.0)
                except ValueError:
                    delay = min(2.0 * attempt, 8.0)
                time.sleep(delay)
            except (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError, OSError) as exc:
                detail = getattr(exc, "reason", None) or exc
                last_error = LLMError(f"LLM request failed: {self._scrub(str(detail))}", retryable=True)
                if attempt >= attempts:
                    raise last_error from exc
                time.sleep(min(2.0 * attempt, 8.0))
        raise last_error or LLMError("LLM request failed")

    def _friendly_http_error(self, status: int, body: str) -> str:
        hint = {
            400: "The request was rejected (bad request / unsupported parameter).",
            401: "API key was rejected (HTTP 401). Check DFIR_API_KEY / OPENCODE_API_KEY or re-authenticate OpenCode.",
            402: "Insufficient balance or payment required (HTTP 402).",
            403: "Access forbidden (HTTP 403). The key may lack access to this model, or the gateway blocked the request.",
            404: "Endpoint or model not found (HTTP 404). Check DFIR_BASE_URL and DFIR_MODEL.",
            429: "Rate limit or quota exceeded (HTTP 429).",
        }.get(status, f"LLM endpoint returned HTTP {status}.")
        return f"{hint} Response: {body or '(empty)'}"

    @staticmethod
    def _normalize_response(data: dict[str, Any]) -> dict[str, Any]:
        choices = data.get("choices") or []
        if not choices:
            raise LLMError(f"LLM response had no choices: {truncate(json.dumps(data)[:400], 300)}")
        choice = choices[0] or {}
        msg = choice.get("message") or {}
        tool_calls = msg.get("tool_calls") or []
        usage = data.get("usage") or {}
        cost = usage.get("cost")
        if cost is None and isinstance(usage.get("opencode"), dict):
            cost = usage["opencode"].get("cost")
        return {
            "role": "assistant",
            "content": msg.get("content"),
            "reasoning_content": msg.get("reasoning_content"),
            "tool_calls": tool_calls,
            "finish_reason": choice.get("finish_reason"),
            "model": data.get("model") or "",
            "usage": {
                "prompt_tokens": int(usage.get("prompt_tokens") or 0),
                "completion_tokens": int(usage.get("completion_tokens") or 0),
                "total_tokens": int(usage.get("total_tokens") or 0),
                "cost": float(cost) if isinstance(cost, (int, float)) else None,
            },
        }
