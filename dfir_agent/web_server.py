"""Local web interface server for dfir-agent (stdlib HTTP server, no framework).

Start with::

    dfir-agent serve
    # http://127.0.0.1:8765

The server binds to loopback by default and has no authentication. It exposes a
JSON API plus a single-page dashboard for creating cases, browsing WSL/Windows
evidence paths, streaming analysis logs, triaging findings, exploring EVTX /
memory / disk / registry / IOCs, reading reports and asking the AI analyst
follow-up questions. Original evidence is never modified.
"""
from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import traceback
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import bleach
import markdown as md_lib

from . import __version__
from .agent import ask_question
from .config import Config
from .db import CaseDB
from .intake import classify_file
from .pipeline import analyze_case, case_paths, create_or_open_case
from .tools import CaseContext, ToolRegistry
from .utils import human_size, json_loads, slugify, truncate, utc_now

WEB_DIR = Path(__file__).resolve().parent / "web"
ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,140}$")
EXPORT_FILES = {
    "report.md": "text/markdown; charset=utf-8",
    "agent_report.md": "text/markdown; charset=utf-8",
    "findings.json": "application/json; charset=utf-8",
    "iocs.json": "application/json; charset=utf-8",
    "timeline.csv": "text/csv; charset=utf-8",
    "case_manifest.json": "application/json; charset=utf-8",
}
ALLOWED_MD_TAGS = set(bleach.sanitizer.ALLOWED_TAGS) | {
    "p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "code", "table", "thead", "tbody",
    "tr", "th", "td", "blockquote", "ul", "ol", "li", "strong", "em", "del", "a", "img", "span", "div", "sup", "sub",
}
ALLOWED_MD_ATTRS = {
    "a": ["href", "title"],
    "code": ["class"],
    "th": ["align"],
    "td": ["align"],
    "img": ["src", "alt", "title"],
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def render_markdown(text: Any) -> str:
    """Render untrusted Markdown (LLM narrative / evidence text) to sanitized HTML."""
    if text is None:
        return ""
    md = md_lib.Markdown(extensions=["tables", "fenced_code", "sane_lists", "nl2br"])
    raw = md.convert(str(text))
    return bleach.clean(raw, tags=ALLOWED_MD_TAGS, attributes=ALLOWED_MD_ATTRS, protocols=["http", "https", "mailto"], strip=True)


def normalize_ui_path(raw: Any) -> str:
    """Accept WSL paths, ~ paths and Windows drive paths (C:\\... -> /mnt/c/...)."""
    s = str(raw or "").strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in {'"', "'"}:
        s = s[1:-1].strip()
    if not s:
        return ""
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", s)
    if m:
        s = f"/mnt/{m.group(1).lower()}/" + m.group(2).replace("\\", "/")
    return os.path.expanduser(s)


def _json_safe(obj: Any) -> Any:
    return json.loads(json.dumps(obj, default=str, ensure_ascii=False))


# ---------------------------------------------------------------------------
# Markdown / evidence helpers
# ---------------------------------------------------------------------------
def _resolve_ref(db: CaseDB, ref: str) -> dict[str, Any]:
    kind, _, ident = str(ref).partition(":")
    out: dict[str, Any] = {"ref": ref, "kind": kind, "ok": False, "text": "unresolved reference"}
    if not ident.isdigit():
        return out
    rid = int(ident)
    try:
        if kind == "evtx":
            r = db.conn.execute("SELECT timestamp, channel, event_id, summary FROM evtx_records WHERE id = ?", (rid,)).fetchone()
            if r:
                out.update(ok=True, text=f"{r['timestamp'] or '?'} [{r['channel']}] {truncate(r['summary'], 260)}")
        elif kind == "process":
            r = db.conn.execute("SELECT pid, ppid, name, cmdline FROM memory_processes WHERE id = ?", (rid,)).fetchone()
            if r:
                out.update(ok=True, text=f"PID {r['pid']} (PPID {r['ppid']}) {r['name']}: {truncate(r['cmdline'] or '', 240)}")
        elif kind == "conn":
            r = db.conn.execute("SELECT pid, process, proto, local_addr, local_port, remote_addr, remote_port, state FROM memory_connections WHERE id = ?", (rid,)).fetchone()
            if r:
                out.update(ok=True, text=f"{r['process']} (PID {r['pid']}) {r['proto']} {r['local_addr']}:{r['local_port']} -> {r['remote_addr']}:{r['remote_port']} {r['state'] or ''}")
        elif kind == "malfind":
            r = db.conn.execute("SELECT pid, process, protection, start_vpn, end_vpn FROM memory_malfind WHERE id = ?", (rid,)).fetchone()
            if r:
                out.update(ok=True, text=f"{r['process']} (PID {r['pid']}) {r['start_vpn']}-{r['end_vpn']} {r['protection']}")
        elif kind == "service":
            r = db.conn.execute("SELECT name, binary, state FROM memory_services WHERE id = ?", (rid,)).fetchone()
            if r:
                out.update(ok=True, text=f"Service {r['name']} [{r['state']}] -> {truncate(r['binary'], 200)}")
        elif kind == "strhit":
            r = db.conn.execute("SELECT pattern_id, offset, text FROM memory_string_hits WHERE id = ?", (rid,)).fetchone()
            if r:
                out.update(ok=True, text=f"Memory string ({r['pattern_id']} @ offset {r['offset']}): {truncate(r['text'], 260)}")
        elif kind == "disk":
            r = db.conn.execute("SELECT path, category, size, deleted, extracted_path, flags_json FROM disk_files WHERE id = ?", (rid,)).fetchone()
            if r:
                out.update(ok=True, text=f"Disk file [{r['category']}] {r['path']} ({r['size']} bytes){' (deleted)' if r['deleted'] else ''}")
        elif kind == "reg":
            r = db.conn.execute("SELECT hive, category, key_path, value_name, value_data FROM registry_entries WHERE id = ?", (rid,)).fetchone()
            if r:
                out.update(ok=True, text=f"Registry [{r['category']}] {r['key_path']} :: {r['value_name']} = {truncate(r['value_data'], 220)}")
        elif kind == "ioc":
            r = db.conn.execute("SELECT type, value, occurrence_count FROM iocs WHERE id = ?", (rid,)).fetchone()
            if r:
                out.update(ok=True, text=f"IOC {r['type']}={r['value']} (occurrences: {r['occurrence_count']})")
        elif kind == "evidence":
            r = db.conn.execute("SELECT kind, path, sha256, status FROM evidence WHERE id = ?", (rid,)).fetchone()
            if r:
                out.update(ok=True, text=f"Evidence #{rid} {r['kind']} {Path(r['path']).name} sha256={r['sha256'][:24]}… status={r['status']}")
        elif kind == "tool":
            r = db.conn.execute("SELECT tool, plugin, status, summary, error FROM tool_runs WHERE id = ?", (rid,)).fetchone()
            if r:
                out.update(ok=True, text=f"Tool run {r['tool']}/{r['plugin'] or '-'} [{r['status']}] {truncate(r['error'] or r['summary'] or '', 220)}")
    except sqlite3.Error as exc:
        out["text"] = f"lookup error: {exc}"
    return out


def _finding_api(db: CaseDB, f: dict[str, Any], *, resolve: bool = True) -> dict[str, Any]:
    desc = str(f.get("description") or "")
    rec = f.get("recommendation")
    refs = f.get("evidence_refs_json") or []
    return {
        "ref": f"F-{f['id']}",
        "id": f["id"],
        "title": f["title"],
        "severity": f["severity"],
        "confidence": f["confidence"],
        "status": f["status"],
        "category": f.get("category"),
        "source": f.get("source"),
        "rule_id": f.get("rule_id"),
        "description": desc,
        "description_html": render_markdown(desc),
        "recommendation": rec,
        "recommendation_html": render_markdown(rec) if rec else "",
        "evidence_refs": refs,
        "evidence_details": [_resolve_ref(db, r) for r in refs] if resolve else [],
        "mitre": f.get("mitre_json") or [],
        "close_reason": f.get("close_reason"),
        "created_at": f.get("created_at"),
        "updated_at": f.get("updated_at"),
    }


def _get_finding_row(db: CaseDB, fid: int) -> dict[str, Any] | None:
    row = db.conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["evidence_refs_json"] = json_loads(d.get("evidence_refs_json"), default=[])
    d["mitre_json"] = json_loads(d.get("mitre_json"), default=[])
    return d


def _agent_usage(db: CaseDB) -> dict[str, Any]:
    try:
        r = db.conn.execute(
            "SELECT SUM(CASE WHEN kind LIKE 'llm%' THEN 1 ELSE 0 END) llm_calls, SUM(CASE WHEN kind = 'tool' THEN 1 ELSE 0 END) tool_calls, "
            "COALESCE(SUM(prompt_tokens),0) prompt_tokens, COALESCE(SUM(completion_tokens),0) completion_tokens, COALESCE(SUM(cost),0) cost FROM agent_steps"
        ).fetchone()
        return {
            "llm_calls": int(r["llm_calls"] or 0),
            "tool_calls": int(r["tool_calls"] or 0),
            "prompt_tokens": int(r["prompt_tokens"] or 0),
            "completion_tokens": int(r["completion_tokens"] or 0),
            "total_tokens": int(r["prompt_tokens"] or 0) + int(r["completion_tokens"] or 0),
            "cost": float(r["cost"] or 0.0),
        }
    except sqlite3.Error:
        return {"llm_calls": 0, "tool_calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cost": 0.0}


def _ro_connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3.0)
    conn.row_factory = sqlite3.Row
    return conn


def _case_summary_ro(case_id: str, case_dir: Path, db_path: Path) -> dict[str, Any]:
    base = {
        "id": case_id,
        "case_dir": str(case_dir),
        "name": case_dir.name,
        "status": "unknown",
        "created_at": None,
        "updated_at": None,
        "evidence_count": 0,
        "findings_total": 0,
        "findings_active": 0,
        "findings_dismissed": 0,
        "findings_by_severity": {},
        "evtx_records": 0,
        "report_exists": (case_dir / "report.md").exists(),
        "error": None,
    }
    try:
        conn = _ro_connect(db_path)
        try:
            r = conn.execute("SELECT name, status, created_at, updated_at FROM cases WHERE id = 1").fetchone()
            if r:
                base.update(name=r["name"], status=r["status"], created_at=r["created_at"], updated_at=r["updated_at"])
            base["evidence_count"] = conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
            base["evtx_records"] = conn.execute("SELECT COUNT(*) FROM evtx_records").fetchone()[0]
            rows = conn.execute("SELECT status, severity, COUNT(*) c FROM findings GROUP BY status, severity").fetchall()
            by_sev: dict[str, int] = {}
            for row in rows:
                if row["status"] == "dismissed":
                    base["findings_dismissed"] += row["c"]
                else:
                    base["findings_active"] += row["c"]
                    by_sev[row["severity"]] = by_sev.get(row["severity"], 0) + row["c"]
            base["findings_total"] = base["findings_active"] + base["findings_dismissed"]
            base["findings_by_severity"] = by_sev
        finally:
            conn.close()
    except sqlite3.Error as exc:
        base["error"] = f"database not ready: {exc}"
    return base


# ---------------------------------------------------------------------------
# Case registry (default cases dir + user-opened external case folders)
# ---------------------------------------------------------------------------
class CaseRegistry:
    def __init__(self, cases_root: Path, cfg: Config):
        self.cases_root = Path(cases_root).expanduser().resolve()
        self.cfg = cfg
        self.registry_path = Path(cfg.home).expanduser() / "web_cases.json"
        self._lock = threading.RLock()
        self._external = self._load()

    def _load(self) -> dict[str, str]:
        try:
            data = json.loads(self.registry_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): str(v) for k, v in data.items() if ID_RE.match(str(k))}
        except (OSError, ValueError):
            pass
        return {}

    def _save(self) -> None:
        try:
            self.registry_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.registry_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._external, indent=2), encoding="utf-8")
            tmp.replace(self.registry_path)
        except OSError:
            pass

    def create_case_dir(self, name: str) -> Path:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        slug = slugify(name, fallback="case")
        with self._lock:
            self.cases_root.mkdir(parents=True, exist_ok=True)
            candidate = self.cases_root / f"{slug}-{stamp}"
            n = 2
            while candidate.exists():
                candidate = self.cases_root / f"{slug}-{stamp}-{n}"
                n += 1
            return candidate

    def resolve(self, case_id: str) -> Path | None:
        if not case_id or not ID_RE.match(case_id) or ".." in case_id:
            return None
        with self._lock:
            direct = (self.cases_root / case_id).resolve()
            if self._is_case_dir(direct):
                return direct
            ext = self._external.get(case_id)
            if ext:
                p = Path(ext)
                if self._is_case_dir(p):
                    return p
        return None

    @staticmethod
    def _is_case_dir(path: Path) -> bool:
        try:
            return path.is_dir() and (path / "case.db").is_file() and str(path.resolve()).startswith("/")
        except OSError:
            return False

    def register_existing(self, raw_path: str) -> Path:
        p = Path(normalize_ui_path(raw_path)).expanduser()
        try:
            p = p.resolve()
        except OSError as exc:
            raise ApiError(400, f"Invalid case path: {exc}") from exc
        if not self._is_case_dir(p):
            raise ApiError(400, f"No case.db found in folder: {p}")
        with self._lock:
            if p.parent != self.cases_root and p.name.startswith("x-"):
                # external folder already carrying an external id
                self._external[p.name] = str(p)
                self._save()
            elif p.parent != self.cases_root:
                cid = "x-" + hashlib.sha1(str(p).encode("utf-8")).hexdigest()[:10]
                self._external[cid] = str(p)
                self._save()
        return p

    def case_id_for(self, case_dir: Path) -> str:
        p = case_dir.resolve()
        if p.parent == self.cases_root:
            return p.name
        with self._lock:
            for cid, val in self._external.items():
                if Path(val).resolve() == p:
                    return cid
            cid = "x-" + hashlib.sha1(str(p).encode("utf-8")).hexdigest()[:10]
            self._external[cid] = str(p)
            self._save()
            return cid

    def list_cases(self) -> list[dict[str, Any]]:
        candidates: dict[str, Path] = {}
        with self._lock:
            ext = dict(self._external)
        if self.cases_root.is_dir():
            for child in sorted(self.cases_root.iterdir()):
                if child.is_dir() and (child / "case.db").is_file():
                    candidates[child.name] = child
        for cid, path in ext.items():
            p = Path(path)
            if self._is_case_dir(p) and cid not in candidates:
                candidates[cid] = p
        cases = []
        for cid, p in candidates.items():
            summary = _case_summary_ro(cid, p, p / "case.db")
            summary["mtime"] = p.stat().st_mtime if p.exists() else 0
            cases.append(summary)
        cases.sort(key=lambda c: (c.get("updated_at") or "", c.get("mtime") or 0), reverse=True)
        for c in cases:
            c.pop("mtime", None)
        return cases


# ---------------------------------------------------------------------------
# Background jobs
# ---------------------------------------------------------------------------
class JobManager:
    def __init__(self, keep: int = 40):
        self._jobs: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []
        self._lock = threading.RLock()
        self._keep = keep

    def active(self) -> dict[str, Any] | None:
        with self._lock:
            for jid in reversed(self._order):
                j = self._jobs.get(jid)
                if j and j["status"] == "running":
                    return j
        return None

    def start(self, kind: str, case_id: str, case_dir: str, fn: Callable[[Callable[[str], None]], Any]) -> str:
        with self._lock:
            act = self.active()
            if act:
                raise ApiError(409, f"Another job is already running ({act['kind']} for case {act['case_id']}); wait for it to finish.")
            jid = secrets.token_hex(6)
            now = utc_now()
            job: dict[str, Any] = {
                "id": jid, "kind": kind, "case_id": case_id, "case_dir": case_dir,
                "status": "running", "logs": [], "result": None, "error": None,
                "created_at": now, "finished_at": None, "started_monotonic": time.monotonic(),
            }
            self._jobs[jid] = job
            self._order.append(jid)
            while len(self._order) > self._keep:
                old = self._order.pop(0)
                if self._jobs.get(old, {}).get("status") != "running":
                    self._jobs.pop(old, None)

        def log(msg: str) -> None:
            line = f"[{time.strftime('%H:%M:%S')}] {msg}"
            with self._lock:
                job["logs"].append(line)

        def runner() -> None:
            try:
                result = fn(log)
                with self._lock:
                    job["result"] = _json_safe(result)
                    job["status"] = "done"
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    job["error"] = f"{type(exc).__name__}: {exc}"
                    job["logs"].append(f"[{time.strftime('%H:%M:%S')}] ERROR: {job['error']}")
                    job["status"] = "error"
                traceback.print_exc()
            finally:
                with self._lock:
                    job["finished_at"] = utc_now()

        threading.Thread(target=runner, name=f"dfir-job-{jid}", daemon=True).start()
        return jid

    def get(self, jid: str, since: int = 0) -> dict[str, Any] | None:
        with self._lock:
            j = self._jobs.get(jid)
            if not j:
                return None
            logs = j["logs"]
            start = max(0, min(int(since), len(logs)))
            out = {k: j[k] for k in ("id", "kind", "case_id", "case_dir", "status", "result", "error", "created_at", "finished_at")}
            out["logs"] = list(logs[start:])
            out["log_count"] = len(logs)
            out["since"] = start
            if j["status"] == "running":
                out["elapsed_seconds"] = round(time.monotonic() - j["started_monotonic"], 1)
            return out

    def wait(self, jid: str, timeout: float = 120.0) -> dict[str, Any] | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            j = self.get(jid)
            if j and j["status"] != "running":
                return j
            time.sleep(0.15)
        return self.get(jid)


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------
class DFIRRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"dfir-agent-ui/{__version__}"

    def log_message(self, fmt: str, *args: Any) -> None:
        if getattr(self.server, "quiet", False):
            return
        sys.stderr.write(f"[web] {self.address_string()} {fmt % args}\n")

    # ------------------------------------------------------------- plumbing
    def _send(self, status: int, body: bytes, content_type: str, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, obj: Any) -> None:
        body = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _read_json(self, *, allow_empty: bool = False) -> dict[str, Any]:
        ctype = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in ctype:
            raise ApiError(415, "Content-Type must be application/json")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "Invalid Content-Length")
        if length > 2_000_000:
            raise ApiError(413, "Request body too large")
        raw = self.rfile.read(length) if length > 0 else b""
        if not raw.strip():
            if allow_empty:
                return {}
            raise ApiError(400, "Request body must be a JSON object")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ApiError(400, f"Invalid JSON: {exc}")
        if not isinstance(data, dict):
            raise ApiError(400, "Request body must be a JSON object")
        return data

    def _q(self, qs: dict[str, list[str]], key: str, default: str = "") -> str:
        vals = qs.get(key)
        return str(vals[0]) if vals else default

    def _qint(self, qs: dict[str, list[str]], key: str, default: int, lo: int = 0, hi: int = 500) -> int:
        try:
            v = int(self._q(qs, key, str(default)))
        except ValueError:
            v = default
        return max(lo, min(hi, v))

    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle("PATCH")

    def _handle(self, method: str) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = urllib.parse.unquote(parsed.path)
        qs = urllib.parse.parse_qs(parsed.query)
        try:
            if method == "GET" and path in ("/", "/index.html"):
                return self._serve_static("index.html", "text/html; charset=utf-8")
            if method == "GET" and path == "/favicon.ico":
                return self._send(204, b"", "image/x-icon")
            if method == "GET" and path.startswith("/static/"):
                name = path[len("/static/"):]
                if name not in {"app.js", "style.css"}:
                    raise ApiError(404, "Static file not found")
                ctype = "application/javascript; charset=utf-8" if name.endswith(".js") else "text/css; charset=utf-8"
                return self._serve_static(f"static/{name}", ctype)
            if not path.startswith("/api/"):
                raise ApiError(404, "Not found")
            return self._route_api(method, path, qs)
        except ApiError as exc:
            try:
                self._json(exc.status, {"error": exc.message})
            except (BrokenPipeError, ConnectionResetError):
                pass
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            try:
                self._json(500, {"error": f"Internal server error: {type(exc).__name__}: {exc}"})
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _serve_static(self, rel: str, ctype: str) -> None:
        target = (WEB_DIR / rel).resolve()
        if not str(target).startswith(str(WEB_DIR.resolve())) or not target.is_file():
            raise ApiError(404, "Static asset not found")
        self._send(200, target.read_bytes(), ctype)

    @property
    def registry(self) -> CaseRegistry:
        return self.server.registry  # type: ignore[attr-defined]

    @property
    def jobs(self) -> JobManager:
        return self.server.jobs  # type: ignore[attr-defined]

    @property
    def base_cfg(self) -> Config:
        return self.server.base_cfg  # type: ignore[attr-defined]

    def _case_dir(self, case_id: str) -> Path:
        p = self.registry.resolve(case_id)
        if not p:
            raise ApiError(404, f"Case '{case_id}' not found")
        return p

    def _cfg_for_job(self, *, vol_profile: str | None = None, max_steps: int | None = None) -> Config:
        overrides: dict[str, Any] = {}
        if vol_profile:
            overrides["vol_profile"] = vol_profile
        if max_steps:
            overrides["max_steps"] = max_steps
        cfg = Config.load(**overrides)
        if not cfg.api_key and self.base_cfg.api_key:
            cfg.api_key = self.base_cfg.api_key
            cfg.api_key_source = self.base_cfg.api_key_source
        return cfg

    # ------------------------------------------------------------- routing
    def _route_api(self, method: str, path: str, qs: dict[str, list[str]]) -> None:
        if path == "/api/health" and method == "GET":
            return self._api_health()
        if path == "/api/cases" and method == "GET":
            return self._json(200, {"cases": self.registry.list_cases(), "cases_dir": str(self.registry.cases_root)})
        if path == "/api/cases" and method == "POST":
            return self._api_create_case()
        if path == "/api/cases/open" and method == "POST":
            body = self._read_json()
            p = self.registry.register_existing(str(body.get("path") or ""))
            cid = self.registry.case_id_for(p)
            return self._json(200, {"case_id": cid, "case_dir": str(p)})
        if path == "/api/browse" and method == "GET":
            return self._api_browse(qs)

        m = re.match(r"^/api/jobs/([a-f0-9]+)$", path)
        if m and method == "GET":
            since = self._qint(qs, "since", 0, 0, 1_000_000)
            job = self.jobs.get(m.group(1), since)
            if not job:
                raise ApiError(404, "Job not found")
            return self._json(200, job)

        m = re.match(r"^/api/cases/([A-Za-z0-9._-]+)(/.*)?$", path)
        if not m:
            raise ApiError(404, "Unknown API endpoint")
        case_id = m.group(1)
        sub = m.group(2) or ""
        case_dir = self._case_dir(case_id)
        db_path = case_posix = (case_dir / "case.db")

        if sub == "" and method == "GET":
            return self._api_case_summary(case_id, case_dir, db_path)
        if sub == "/findings" and method == "GET":
            return self._api_findings(case_id, case_dir, qs)
        m2 = re.match(r"^/findings/(\d+)$", sub)
        if m2 and method == "PATCH":
            return self._api_update_finding(case_id, case_dir, int(m2.group(1)))
        if sub == "/timeline" and method == "GET":
            return self._api_timeline(case_id, case_dir, qs)
        if sub == "/events" and method == "GET":
            return self._api_events(case_id, case_dir, qs)
        m2 = re.match(r"^/events/(\d+)$", sub)
        if m2 and method == "GET":
            return self._api_event_detail(case_id, case_dir, int(m2.group(1)))
        if sub == "/memory" and method == "GET":
            return self._api_memory(case_id, case_dir, qs)
        if sub == "/disk" and method == "GET":
            return self._api_disk(case_id, case_dir, qs)
        m2 = re.match(r"^/disk/files/(\d+)/preview$", sub)
        if m2 and method == "GET":
            return self._api_file_preview(case_id, case_dir, int(m2.group(1)))
        if sub == "/iocs" and method == "GET":
            return self._api_iocs(case_id, case_dir, qs)
        if sub == "/report" and method == "GET":
            return self._api_report(case_id, case_dir)
        if sub == "/report/download" and method == "GET":
            return self._api_download(case_dir, "report.md", attachment=True)
        m2 = re.match(r"^/export/([A-Za-z0-9._-]+)$", sub)
        if m2 and method == "GET":
            return self._api_download(case_dir, m2.group(1), attachment=True)
        if sub == "/ask" and method == "POST":
            return self._api_ask(case_id, case_dir)
        if sub == "/analyze" and method == "POST":
            return self._api_analyze_existing(case_id, case_dir)
        raise ApiError(404, "Unknown API endpoint")

    # ------------------------------------------------------------- API: misc
    def _api_health(self) -> None:
        cfg = self.base_cfg
        self._json(200, {
            "ok": True,
            "version": __version__,
            "model": cfg.model,
            "base_url": cfg.base_url,
            "api_key_configured": bool(cfg.api_key),
            "api_key_source": cfg.api_key_source,
            "home": str(cfg.home),
            "cases_dir": str(self.registry.cases_root),
            "python": sys.version.split()[0],
            "platform": sys.platform,
        })

    def _api_browse(self, qs: dict[str, list[str]]) -> None:
        raw = self._q(qs, "path", "") or str(Path.home())
        s = normalize_ui_path(raw)
        p = Path(s)
        try:
            p = p.resolve()
        except OSError as exc:
            raise ApiError(400, f"Invalid path: {exc}")
        if p.is_file():
            p = p.parent
        if not p.exists() or not p.is_dir():
            raise ApiError(404, f"Directory not found: {p}")
        dirs: list[dict[str, Any]] = []
        files: list[dict[str, Any]] = []
        try:
            entries = sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
        except OSError as exc:
            raise ApiError(403, f"Cannot read directory: {exc}")
        for entry in entries:
            if entry.name.startswith("."):
                continue
            try:
                if entry.is_dir():
                    if len(dirs) < 250:
                        dirs.append({"name": entry.name, "path": str(entry)})
                    continue
                if not entry.is_file():
                    continue
                try:
                    kind, subtype, _reason = classify_file(entry)
                except ValueError:
                    continue
                if len(files) < 400:
                    st = entry.stat()
                    files.append({
                        "name": entry.name, "path": str(entry), "size": st.st_size,
                        "size_human": human_size(st.st_size), "kind": kind, "subtype": subtype,
                        "ext": entry.suffix.lower(),
                    })
            except OSError:
                continue
        shortcuts = []
        for label, sp in (
            ("Home", Path.home()), ("/mnt/c", Path("/mnt/c")), ("/mnt/d", Path("/mnt/d")), ("/mnt/e", Path("/mnt/e")),
            ("Cases dir", self.registry.cases_root), ("/", Path("/")),
        ):
            try:
                if sp.exists():
                    shortcuts.append({"label": label, "path": str(sp)})
            except OSError:
                pass
        parent = str(p.parent) if p.parent != p else None
        self._json(200, {"path": str(p), "parent": parent, "dirs": dirs, "files": files, "shortcuts": shortcuts})

    def _api_create_case(self) -> None:
        body = self._read_json()
        name = str(body.get("name") or "").strip() or f"Case {time.strftime('%Y-%m-%d %H:%M')}"
        if len(name) > 160:
            name = name[:160]
        evidence = body.get("evidence") or []
        if not isinstance(evidence, list) or not evidence:
            raise ApiError(400, "Add at least one evidence file (EVTX, memory or disk image)")
        specs: list[dict[str, str]] = []
        seen: set[str] = set()
        for item in evidence:
            if isinstance(item, str):
                item = {"path": item, "kind": "auto"}
            if not isinstance(item, dict):
                raise ApiError(400, "Each evidence entry must be a path string or {path, kind}")
            kind = str(item.get("kind") or "auto").lower().strip()
            if kind not in {"auto", "evtx", "memory", "disk"}:
                raise ApiError(400, f"Invalid kind '{kind}' for {item.get('path')!r} (use auto|evtx|memory|disk)")
            raw_path = normalize_ui_path(item.get("path"))
            if not raw_path:
                raise ApiError(400, "Empty evidence path")
            p = Path(raw_path).expanduser()
            if not p.exists() or not p.is_file():
                raise ApiError(400, f"Evidence file not found: {raw_path}")
            try:
                resolved = str(p.resolve())
            except OSError as exc:
                raise ApiError(400, f"Cannot resolve path {raw_path}: {exc}")
            if resolved in seen:
                continue
            try:
                classify_file(Path(resolved), kind)
            except ValueError as exc:
                raise ApiError(400, str(exc))
            seen.add(resolved)
            specs.append({"path": resolved, "kind": kind})
        use_llm = bool(body.get("use_llm", True))
        vol_profile = str(body.get("vol_profile") or "standard").lower()
        if vol_profile not in {"quick", "standard", "full"}:
            raise ApiError(400, "vol_profile must be quick, standard or full")
        try:
            max_steps = int(body.get("max_steps") or 32)
        except (TypeError, ValueError):
            raise ApiError(400, "max_steps must be an integer")
        max_steps = max(4, min(80, max_steps))

        case_dir = self.registry.create_case_dir(name)
        overrides = {s["path"]: s["kind"] for s in specs if s["kind"] != "auto"}
        paths = [s["path"] for s in specs]
        base_cfg = self.base_cfg

        def job_fn(log: Callable[[str], None]) -> dict[str, Any]:
            cfg = self._cfg_for_job(vol_profile=vol_profile, max_steps=max_steps)
            effective_llm = use_llm
            if use_llm and not cfg.api_key:
                log("! No LLM API key configured — running deterministic analysis only (add key via env/config and re-run AI analysis).")
                effective_llm = False
            log(f"Case '{name}' → {case_dir}")
            log(f"Evidence: {len(paths)} file(s); LLM analyst: {'DeepSeek V4.1 Flash' if effective_llm else 'disabled'}; Volatility profile: {vol_profile}")
            summary = analyze_case(case_dir, paths, cfg=cfg, case_name=name, kind_overrides=overrides, use_llm=effective_llm, log=log)
            agent = summary.get("agent") or {}
            return {
                "case_id": case_dir.name,
                "case_dir": str(case_dir),
                "report": summary.get("report"),
                "counts": summary.get("counts"),
                "detections": summary.get("detections"),
                "agent": {
                    "ran": agent.get("ran"), "error": agent.get("error"), "model": agent.get("model"),
                    "steps": agent.get("steps"), "usage": agent.get("usage"),
                },
            }

        jid = self.jobs.start("analyze", case_dir.name, str(case_dir), job_fn)
        self._json(202, {"job_id": jid, "case_id": case_dir.name, "case_dir": str(case_dir)})

    # ---------------------------------------------------------- API: summary
    def _api_case_summary(self, case_id: str, case_dir: Path, db_path: Path) -> None:
        with CaseDB(db_path) as db:
            case = db.get_case()
            counts = db.counts_summary()
            evidence = []
            for ev in db.list_evidence():
                meta = ev.get("metadata") or {}
                warnings = meta.get("warnings") if isinstance(meta, dict) else []
                evidence.append({
                    "id": ev["id"], "file": Path(ev["path"]).name, "kind": ev["kind"], "subtype": ev.get("subtype"),
                    "status": ev["status"], "size": ev["size"], "size_human": human_size(ev["size"]), "sha256": ev["sha256"],
                    "error": ev.get("error"), "warnings": warnings or [], "created_at": ev.get("created_at"),
                    "parser": meta.get("parser") if isinstance(meta, dict) else None,
                })
            findings_rows = db.list_findings()
            by_status = {"open": 0, "confirmed": 0, "dismissed": 0}
            by_sev_active: dict[str, int] = {}
            for f in findings_rows:
                by_status[f["status"]] = by_status.get(f["status"], 0) + 1
                if f["status"] != "dismissed":
                    by_sev_active[f["severity"]] = by_sev_active.get(f["severity"], 0) + 1
            top = sorted([f for f in findings_rows if f["status"] != "dismissed"], key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["id"]))[:6]
            issues = db.conn.execute(
                "SELECT id, evidence_id, tool, plugin, status, error, summary FROM tool_runs WHERE status NOT IN ('ok') ORDER BY id DESC LIMIT 15"
            ).fetchall()
            tl = db.conn.execute("SELECT COUNT(*) c, MIN(ts) lo, MAX(ts) hi FROM timeline").fetchone()
            evtx_bounds = db.conn.execute("SELECT MIN(timestamp) lo, MAX(timestamp) hi FROM evtx_records").fetchone()
            top_iocs = db.conn.execute(
                "SELECT id, type, value, occurrence_count FROM iocs WHERE is_public = 1 AND is_common = 0 ORDER BY occurrence_count DESC, id LIMIT 8"
            ).fetchall()
            agent = _agent_usage(db)
            reports = {
                name: (case_dir / name).exists()
                for name in ("report.md", "agent_report.md", "findings.json", "iocs.json", "timeline.csv", "case_manifest.json")
            }
            report_mtime = None
            if (case_dir / "report.md").exists():
                report_mtime = datetime.fromtimestamp((case_dir / "report.md").stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            payload = {
                "id": case_id,
                "case_dir": str(case_dir),
                "name": case.get("name"),
                "status": case.get("status"),
                "created_at": case.get("created_at"),
                "updated_at": case.get("updated_at"),
                "has_ai_narrative": bool(case.get("agent_report")),
                "counts": counts,
                "disk_extracted": db.conn.execute("SELECT COUNT(*) FROM disk_files WHERE extracted_path IS NOT NULL").fetchone()[0],
                "evidence": evidence,
                "findings_summary": {
                    "total": len(findings_rows), "by_status": by_status, "active_by_severity": by_sev_active,
                    "dismissed": by_status.get("dismissed", 0),
                },
                "top_findings": [
                    {"ref": f"F-{f['id']}", "id": f["id"], "title": f["title"], "severity": f["severity"], "confidence": f["confidence"], "status": f["status"], "source": f["source"], "category": f.get("category")}
                    for f in top
                ],
                "agent": agent,
                "reports": reports,
                "report_updated_at": report_mtime,
                "parser_issues": [
                    {"ref": f"tool:{r['id']}", "evidence_id": r["evidence_id"], "tool": r["tool"], "plugin": r["plugin"], "status": r["status"], "detail": truncate(r["error"] or r["summary"] or "", 260)}
                    for r in issues
                ],
                "timeline": {"count": tl["c"], "first": tl["lo"], "last": tl["hi"]},
                "evtx_time_range": [evtx_bounds["lo"], evtx_bounds["hi"]] if evtx_bounds else [None, None],
                "top_iocs": [{"ref": f"ioc:{r['id']}", "type": r["type"], "value": r["value"], "occurrences": r["occurrence_count"]} for r in top_iocs],
            }
        self._json(200, payload)

    # --------------------------------------------------------- API: findings
    def _api_findings(self, case_id: str, case_dir: Path, qs: dict[str, list[str]]) -> None:
        status_f = self._q(qs, "status", "").lower()
        sev_f = self._q(qs, "severity", "").lower()
        query = self._q(qs, "q", "").strip().lower()
        with CaseDB(case_dir / "case.db") as db:
            rows = db.list_findings()
            out = []
            for f in rows:
                if status_f and f["status"] != status_f:
                    continue
                if sev_f and f["severity"] != sev_f:
                    continue
                if query:
                    blob = " ".join(str(f.get(k) or "") for k in ("title", "description", "category", "mitre_json", "evidence_refs_json")).lower()
                    if query not in blob:
                        continue
                out.append(_finding_api(db, f))
            out.sort(key=lambda x: (x["status"] == "dismissed", SEV_ORDER.get(x["severity"], 9), x["id"]))
            counts = {
                "all": len(rows),
                "open": sum(1 for f in rows if f["status"] == "open"),
                "confirmed": sum(1 for f in rows if f["status"] == "confirmed"),
                "dismissed": sum(1 for f in rows if f["status"] == "dismissed"),
            }
        self._json(200, {"findings": out, "counts": counts})

    def _api_update_finding(self, case_id: str, case_dir: Path, fid: int) -> None:
        body = self._read_json()
        allowed = {"status", "close_reason", "severity", "confidence", "description", "recommendation", "add_evidence_refs", "mitre", "category", "title"}
        args: dict[str, Any] = {"finding": fid}
        for key in allowed:
            if key in body and body[key] is not None:
                args[key] = body[key]
        if len(args) == 1:
            raise ApiError(400, "No finding fields supplied")
        cfg = self._cfg_for_job()
        with CaseDB(case_dir / "case.db") as db:
            ctx = CaseContext(case_dir=case_dir, db=db, cfg=cfg, paths=case_paths(case_dir))
            registry = ToolRegistry(ctx)
            outcome = registry.execute("update_finding", args)
            payload = outcome["payload"]
            if "error" in payload:
                raise ApiError(400, str(payload["error"]))
            row = _get_finding_row(db, fid)
            if not row:
                raise ApiError(404, "Finding not found")
            result = _finding_api(db, row)
        self._json(200, {"finding": result, "message": f"{result['ref']} updated ({result['status']})"})

    # --------------------------------------------------------- API: timeline
    def _api_timeline(self, case_id: str, case_dir: Path, qs: dict[str, list[str]]) -> None:
        clauses, params = [], []
        source = self._q(qs, "source", "")
        q = self._q(qs, "q", "").strip()
        if source:
            clauses.append("source = ?")
            params.append(source)
        if q:
            clauses.append("(summary LIKE ? ESCAPE '\\' OR entity LIKE ? ESCAPE '\\' OR kind LIKE ? ESCAPE '\\')")
            like = f"%{q}%"
            params += [like, like, like]
        limit = self._qint(qs, "limit", 100, 1, 500)
        offset = self._qint(qs, "offset", 0, 0, 1_000_000)
        order = "DESC" if self._q(qs, "order", "asc").lower() == "desc" else "ASC"
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with CaseDB(case_dir / "case.db") as db:
            total = db.conn.execute(f"SELECT COUNT(*) FROM timeline{where}", tuple(params)).fetchone()[0]
            rows = db.conn.execute(
                f"SELECT * FROM timeline{where} ORDER BY ts {order}, id {order} LIMIT ? OFFSET ?", tuple(params + [limit, offset])
            ).fetchall()
            events = []
            ref_map = {"evtx": "evtx", "process": "process", "malfind": "malfind", "disk": "disk", "reg": "reg", "tool": "tool", "conn": "conn", "ioc": "ioc", "evidence": "evidence", "strhit": "strhit", "service": "service"}
            for r in rows:
                ref = f"{ref_map.get(r['ref_table'], r['ref_table'])}:{r['ref_id']}" if r["ref_table"] and r["ref_id"] else None
                events.append({"id": r["id"], "ts": r["ts"], "source": r["source"], "kind": r["kind"], "summary": r["summary"], "entity": r["entity"], "ref": ref, "evidence_id": r["evidence_id"]})
        self._json(200, {"total": total, "events": events, "limit": limit, "offset": offset})

    # ----------------------------------------------------------- API: events
    def _api_events(self, case_id: str, case_dir: Path, qs: dict[str, list[str]]) -> None:
        clauses, params = [], []
        ev_id = self._q(qs, "event_id", "").strip()
        if ev_id:
            try:
                clauses.append("event_id = ?")
                params.append(int(ev_id))
            except ValueError:
                raise ApiError(400, "event_id must be an integer")
        channel = self._q(qs, "channel", "").strip()
        if channel:
            clauses.append("channel LIKE ? ESCAPE '\\'")
            params.append(f"%{channel}%")
        q = self._q(qs, "q", "").strip()
        if q:
            clauses.append("(summary LIKE ? ESCAPE '\\' OR data_json LIKE ? ESCAPE '\\' OR user_name LIKE ? ESCAPE '\\' OR computer LIKE ? ESCAPE '\\')")
            like = f"%{q}%"
            params += [like, like, like, like]
        limit = self._qint(qs, "limit", 50, 1, 200)
        offset = self._qint(qs, "offset", 0, 0, 1_000_000)
        order = "ASC" if self._q(qs, "order", "desc").lower() == "asc" else "DESC"
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with CaseDB(case_dir / "case.db") as db:
            total = db.conn.execute(f"SELECT COUNT(*) FROM evtx_records{where}", tuple(params)).fetchone()[0]
            rows = db.conn.execute(
                f"SELECT id, timestamp, channel, event_id, computer, user_name, summary, source_file FROM evtx_records{where} ORDER BY timestamp {order}, id {order} LIMIT ? OFFSET ?",
                tuple(params + [limit, offset]),
            ).fetchall()
            channels = [r[0] for r in db.conn.execute("SELECT DISTINCT channel FROM evtx_records WHERE channel IS NOT NULL ORDER BY channel").fetchall()]
            events = [
                {"ref": f"evtx:{r['id']}", "id": r["id"], "timestamp": r["timestamp"], "channel": r["channel"], "event_id": r["event_id"], "computer": r["computer"], "user": r["user_name"], "summary": r["summary"], "source_file": r["source_file"]}
                for r in rows
            ]
        self._json(200, {"total": total, "events": events, "channels": channels, "limit": limit, "offset": offset})

    def _api_event_detail(self, case_id: str, case_dir: Path, eid: int) -> None:
        with CaseDB(case_dir / "case.db") as db:
            r = db.conn.execute("SELECT * FROM evtx_records WHERE id = ?", (eid,)).fetchone()
            if not r:
                raise ApiError(404, "Event not found")
            data = json_loads(r["data_json"], default={})
            out = {
                "ref": f"evtx:{r['id']}", "id": r["id"], "timestamp": r["timestamp"], "channel": r["channel"], "event_id": r["event_id"],
                "computer": r["computer"], "user": r["user_name"], "record_id": r["record_id"], "provider": r["provider"],
                "level": r["level"], "source_file": r["source_file"], "summary": r["summary"], "data": data,
                "data_json": json.dumps(data, indent=2, ensure_ascii=False), "raw_xml": r["raw_xml"] or "",
            }
        self._json(200, out)

    # ----------------------------------------------------------- API: memory
    def _api_memory(self, case_id: str, case_dir: Path, qs: dict[str, list[str]]) -> None:
        table = self._q(qs, "table", "processes").lower()
        q = self._q(qs, "q", "").strip()
        limit = self._qint(qs, "limit", 100, 1, 500)
        offset = self._qint(qs, "offset", 0, 0, 1_000_000)
        like = f"%{q}%"
        with CaseDB(case_dir / "case.db") as db:
            if table == "processes":
                clauses, params = [], []
                if q:
                    clauses.append("(name LIKE ? ESCAPE '\\' OR cmdline LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\' OR suspicious_reason LIKE ? ESCAPE '\\')")
                    params += [like, like, like, like]
                if self._q(qs, "suspicious", "") in {"1", "true"}:
                    clauses.append("suspicious = 1")
                where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
                total = db.conn.execute(f"SELECT COUNT(*) FROM memory_processes{where}", tuple(params)).fetchone()[0]
                rows = db.conn.execute(
                    f"SELECT * FROM memory_processes{where} ORDER BY suspicious DESC, name, pid LIMIT ? OFFSET ?", tuple(params + [limit, offset])
                ).fetchall()
                items = [
                    {"ref": f"process:{r['id']}", "pid": r["pid"], "ppid": r["ppid"], "name": r["name"], "path": r["path"], "cmdline": r["cmdline"],
                     "create_time": r["create_time"], "source": r["source"], "suspicious": bool(r["suspicious"]), "suspicious_reason": r["suspicious_reason"],
                     "threads": r["threads"], "handles": r["handles"], "session_id": r["session_id"]}
                    for r in rows
                ]
            elif table == "connections":
                clauses, params = [], []
                if q:
                    clauses.append("(process LIKE ? ESCAPE '\\' OR remote_addr LIKE ? ESCAPE '\\' OR local_addr LIKE ? ESCAPE '\\')")
                    params += [like, like, like]
                where = (" WHERE " + " AND ".join(clauses)) if clauses else ""

                def _is_public_remote(value: Any) -> bool:
                    try:
                        return bool(value) and ipaddress.ip_address(str(value).split("%")[0]).is_global
                    except ValueError:
                        return False

                if self._q(qs, "public_only", "") in {"1", "true"}:
                    all_rows = db.conn.execute(
                        f"SELECT * FROM memory_connections{where} ORDER BY remote_addr, remote_port", tuple(params)
                    ).fetchall()
                    filtered_rows = [r for r in all_rows if _is_public_remote(r["remote_addr"])]
                    total = len(filtered_rows)
                    rows = filtered_rows[offset: offset + limit]
                else:
                    total = db.conn.execute(f"SELECT COUNT(*) FROM memory_connections{where}", tuple(params)).fetchone()[0]
                    rows = db.conn.execute(
                        f"SELECT * FROM memory_connections{where} ORDER BY remote_addr, remote_port LIMIT ? OFFSET ?", tuple(params + [limit, offset])
                    ).fetchall()
                items = []
                for r in rows:
                    remote = r["remote_addr"]
                    is_pub = _is_public_remote(remote)
                    items.append({
                        "ref": f"conn:{r['id']}", "pid": r["pid"], "process": r["process"], "proto": r["proto"],
                        "local": f"{r['local_addr']}:{r['local_port']}", "remote": f"{r['remote_addr']}:{r['remote_port']}",
                        "remote_addr": remote, "remote_port": r["remote_port"], "state": r["state"], "created": r["created"], "public": is_pub,
                    })
            elif table == "malfind":
                clauses, params = [], []
                if q:
                    clauses.append("(process LIKE ? ESCAPE '\\' OR notes LIKE ? ESCAPE '\\')")
                    params += [like, like]
                where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
                total = db.conn.execute(f"SELECT COUNT(*) FROM memory_malfind{where}", tuple(params)).fetchone()[0]
                rows = db.conn.execute(f"SELECT * FROM memory_malfind{where} ORDER BY process, pid LIMIT ? OFFSET ?", tuple(params + [limit, offset])).fetchall()
                items = [
                    {"ref": f"malfind:{r['id']}", "pid": r["pid"], "process": r["process"], "start_vpn": r["start_vpn"], "end_vpn": r["end_vpn"],
                     "protection": r["protection"], "commit_charge": r["commit_charge"], "notes": r["notes"],
                     "hexdump_preview": r["hexdump_preview"], "disassembly_preview": r["disassembly_preview"]}
                    for r in rows
                ]
            elif table == "services":
                clauses, params = [], []
                if q:
                    clauses.append("(name LIKE ? ESCAPE '\\' OR display_name LIKE ? ESCAPE '\\' OR binary LIKE ? ESCAPE '\\')")
                    params += [like, like, like]
                where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
                total = db.conn.execute(f"SELECT COUNT(*) FROM memory_services{where}", tuple(params)).fetchone()[0]
                rows = db.conn.execute(f"SELECT * FROM memory_services{where} ORDER BY name LIMIT ? OFFSET ?", tuple(params + [limit, offset])).fetchall()
                items = [
                    {"ref": f"service:{r['id']}", "pid": r["pid"], "name": r["name"], "display_name": r["display_name"], "state": r["state"],
                     "service_type": r["service_type"], "binary": r["binary"]}
                    for r in rows
                ]
            elif table == "strings":
                clauses, params = [], []
                if q:
                    clauses.append("(text LIKE ? ESCAPE '\\' OR pattern_id LIKE ? ESCAPE '\\')")
                    params += [like, like]
                where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
                total = db.conn.execute(f"SELECT COUNT(*) FROM memory_string_hits{where}", tuple(params)).fetchone()[0]
                rows = db.conn.execute(f"SELECT * FROM memory_string_hits{where} ORDER BY id LIMIT ? OFFSET ?", tuple(params + [limit, offset])).fetchall()
                items = [{"ref": f"strhit:{r['id']}", "pattern_id": r["pattern_id"], "offset": r["offset"], "text": r["text"]} for r in rows]
            else:
                raise ApiError(400, "table must be processes|connections|malfind|services|strings")
        self._json(200, {"table": table, "total": total, "items": items, "limit": limit, "offset": offset})

    # ------------------------------------------------------------- API: disk
    def _api_disk(self, case_id: str, case_dir: Path, qs: dict[str, list[str]]) -> None:
        tab = self._q(qs, "tab", "files").lower()
        q = self._q(qs, "q", "").strip()
        limit = self._qint(qs, "limit", 100, 1, 500)
        offset = self._qint(qs, "offset", 0, 0, 1_000_000)
        like = f"%{q}%"
        with CaseDB(case_dir / "case.db") as db:
            if tab == "registry":
                clauses, params = [], []
                if q:
                    clauses.append("(key_path LIKE ? ESCAPE '\\' OR value_name LIKE ? ESCAPE '\\' OR value_data LIKE ? ESCAPE '\\' OR hive LIKE ? ESCAPE '\\')")
                    params += [like, like, like, like]
                category = self._q(qs, "category", "").strip()
                if category:
                    clauses.append("category = ?")
                    params.append(category)
                where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
                total = db.conn.execute(f"SELECT COUNT(*) FROM registry_entries{where}", tuple(params)).fetchone()[0]
                rows = db.conn.execute(f"SELECT * FROM registry_entries{where} ORDER BY id LIMIT ? OFFSET ?", tuple(params + [limit, offset])).fetchall()
                cats = [r[0] for r in db.conn.execute("SELECT DISTINCT category FROM registry_entries ORDER BY category").fetchall()]
                items = [
                    {"id": r["id"], "ref": f"reg:{r['id']}", "hive": r["hive"], "hive_path": r["hive_path"], "category": r["category"], "key_path": r["key_path"],
                     "value_name": r["value_name"], "value_data": r["value_data"], "value_type": r["value_type"]}
                    for r in rows
                ]
                return self._json(200, {"tab": "registry", "total": total, "items": items, "categories": cats, "limit": limit, "offset": offset})
            if tab != "files":
                raise ApiError(400, "tab must be files or registry")
            clauses, params = [], []
            if q:
                clauses.append("(path LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' OR inode LIKE ? ESCAPE '\\')")
                params += [like, like, like]
            category = self._q(qs, "category", "").strip()
            if category:
                clauses.append("category = ?")
                params.append(category)
            if self._q(qs, "deleted", "") in {"1", "true"}:
                clauses.append("deleted = 1")
            if self._q(qs, "extracted", "") in {"1", "true"}:
                clauses.append("extracted_path IS NOT NULL")
            where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
            total = db.conn.execute(f"SELECT COUNT(*) FROM disk_files{where}", tuple(params)).fetchone()[0]
            order = "size DESC" if self._q(qs, "order_by", "") == "size" else "mtime DESC NULLS LAST, id"
            rows = db.conn.execute(f"SELECT * FROM disk_files{where} ORDER BY {order} LIMIT ? OFFSET ?", tuple(params + [limit, offset])).fetchall()
            cats = [r[0] for r in db.conn.execute("SELECT DISTINCT category FROM disk_files ORDER BY category").fetchall()]
            items = [
                {"id": r["id"], "ref": f"disk:{r['id']}", "inode": r["inode"], "path": r["path"], "name": r["name"], "size": r["size"],
                 "size_human": human_size(r["size"]), "mode": r["mode"], "is_dir": bool(r["is_dir"]), "deleted": bool(r["deleted"]),
                 "category": r["category"], "mtime": r["mtime"], "ctime": r["ctime"], "atime": r["atime"],
                 "extracted_path": r["extracted_path"], "sha256": r["sha256"], "flags": json_loads(r["flags_json"], default=[]) if r["flags_json"] else []}
                for r in rows
            ]
        self._json(200, {"tab": "files", "total": total, "items": items, "categories": cats, "limit": limit, "offset": offset})

    def _api_file_preview(self, case_id: str, case_dir: Path, fid: int) -> None:
        cfg = self._cfg_for_job()
        with CaseDB(case_dir / "case.db") as db:
            registry = ToolRegistry(CaseContext(case_dir=case_dir, db=db, cfg=cfg, paths=case_paths(case_dir)))
            outcome = registry.execute("read_extracted_file", {"disk_file_id": fid, "max_chars": 16000})
            payload = outcome["payload"]
            if "error" in payload:
                raise ApiError(400, str(payload["error"]))
            result = payload["result"]
            row = db.conn.execute("SELECT id, path, extracted_path, flags_json FROM disk_files WHERE id = ?", (fid,)).fetchone()
            flags = json_loads(row["flags_json"], default=[]) if row and row["flags_json"] else []
        self._json(200, {"file": f"disk:{fid}", "path": row["path"] if row else "", "extracted_path": row["extracted_path"] if row else None, "flags": flags, "preview": result})

    # ------------------------------------------------------------- API: IOCs
    def _api_iocs(self, case_id: str, case_dir: Path, qs: dict[str, list[str]]) -> None:
        clauses, params = ["1=1"], []
        ioc_type = self._q(qs, "type", "").strip()
        if ioc_type:
            clauses.append("type = ?")
            params.append(ioc_type)
        q = self._q(qs, "q", "").strip()
        if q:
            clauses.append("(value LIKE ? ESCAPE '\\' OR normalized LIKE ? ESCAPE '\\')")
            like = f"%{q}%"
            params += [like, like]
        if self._q(qs, "include_common", "") not in {"1", "true"}:
            clauses.append("is_common = 0")
        if self._q(qs, "public_only", "1") not in {"0", "false"}:
            clauses.append("is_public = 1")
        limit = self._qint(qs, "limit", 100, 1, 500)
        offset = self._qint(qs, "offset", 0, 0, 1_000_000)
        where = " WHERE " + " AND ".join(clauses)
        with CaseDB(case_dir / "case.db") as db:
            total = db.conn.execute(f"SELECT COUNT(*) FROM iocs{where}", tuple(params)).fetchone()[0]
            by_type = [dict(r) for r in db.conn.execute(f"SELECT type, COUNT(*) c FROM iocs{where} GROUP BY type ORDER BY c DESC", tuple(params)).fetchall()]
            rows = db.conn.execute(f"SELECT * FROM iocs{where} ORDER BY occurrence_count DESC, id LIMIT ? OFFSET ?", tuple(params + [limit, offset])).fetchall()
            items = []
            ref_map = {"evtx": "evtx", "process": "process", "conn": "conn", "malfind": "malfind", "disk": "disk", "reg": "reg", "ioc": "ioc", "tool": "tool", "evidence": "evidence", "strhit": "strhit", "service": "service"}
            for r in rows:
                occ = db.conn.execute("SELECT * FROM ioc_occurrences WHERE ioc_id = ? ORDER BY seen_at LIMIT 4", (r["id"],)).fetchall()
                items.append({
                    "ref": f"ioc:{r['id']}", "type": r["type"], "value": r["value"], "occurrences": r["occurrence_count"],
                    "first_seen": r["first_seen"], "last_seen": r["last_seen"], "is_public": bool(r["is_public"]), "is_common": bool(r["is_common"]),
                    "samples": [
                        {"source": o["source"], "evidence_id": o["evidence_id"], "context": truncate(o["context"] or "", 240),
                         "ref": f"{o['ref_table']}:{o['ref_id']}" if o["ref_table"] in ref_map and o["ref_id"] else None, "seen_at": o["seen_at"]}
                        for o in occ
                    ],
                })
        self._json(200, {"total": total, "by_type": by_type, "items": items, "limit": limit, "offset": offset})

    # ----------------------------------------------------------- API: report
    def _api_report(self, case_id: str, case_dir: Path) -> None:
        path = case_dir / "report.md"
        if not path.is_file():
            return self._json(200, {"exists": False, "markdown": "", "html": "", "modified": None})
        text = path.read_text(encoding="utf-8", errors="replace")
        self._json(200, {
            "exists": True, "markdown": text, "html": render_markdown(text),
            "modified": datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "bytes": path.stat().st_size,
        })

    def _api_download(self, case_dir: Path, filename: str, attachment: bool = True) -> None:
        if filename not in EXPORT_FILES:
            raise ApiError(404, "File not available for download")
        path = case_dir / filename
        if not path.is_file():
            raise ApiError(404, f"{filename} not found in case")
        disp = f'attachment; filename="{filename}"' if attachment else "inline"
        self._send(200, path.read_bytes(), EXPORT_FILES[filename], {"Content-Disposition": disp})

    # ------------------------------------------------------ API: ask/analyze
    def _api_ask(self, case_id: str, case_dir: Path) -> None:
        body = self._read_json()
        question = str(body.get("question") or "").strip()
        if len(question) < 3:
            raise ApiError(400, "Ask a question (at least 3 characters)")
        if len(question) > 4000:
            raise ApiError(400, "Question is too long (max 4000 characters)")
        cfg = self._cfg_for_job()
        if not cfg.api_key:
            raise ApiError(400, "No LLM API key configured. Add DFIR_API_KEY / ~/.config/dfir-agent/config.json and restart the server.")
        paths = case_paths(case_dir)

        def job_fn(log: Callable[[str], None]) -> dict[str, Any]:
            log(f"Question: {truncate(question, 300)}")
            with CaseDB(paths["db"]) as db:
                res = ask_question(db, cfg, paths, question, log=log, max_steps=min(cfg.max_steps, 14))
            if not res.get("answer"):
                raise RuntimeError(res.get("error") or "The analyst produced no answer")
            usage = res.get("usage") or {}
            return {
                "answer": res["answer"], "answer_html": render_markdown(res["answer"]),
                "usage": {"steps": res.get("steps"), "llm_calls": usage.get("llm_calls"), "tool_calls": usage.get("tool_calls"),
                          "total_tokens": usage.get("total_tokens"), "cost": usage.get("cost") if usage.get("cost_known") else None},
                "transcript_path": res.get("transcript_path"),
            }

        jid = self.jobs.start("ask", case_id, str(case_dir), job_fn)
        self._json(202, {"job_id": jid})

    def _api_analyze_existing(self, case_id: str, case_dir: Path) -> None:
        body = self._read_json(allow_empty=True)
        use_llm = bool(body.get("use_llm", True))
        vol_profile = str(body.get("vol_profile") or "standard").lower()
        if vol_profile not in {"quick", "standard", "full"}:
            raise ApiError(400, "vol_profile must be quick, standard or full")
        try:
            max_steps = int(body.get("max_steps") or 32)
        except (TypeError, ValueError):
            raise ApiError(400, "max_steps must be an integer")
        max_steps = max(4, min(80, max_steps))
        cfg = self._cfg_for_job(vol_profile=vol_profile, max_steps=max_steps)
        if use_llm and not cfg.api_key:
            raise ApiError(400, "No LLM API key configured. Use offline/deterministic re-run or configure a key first.")

        def job_fn(log: Callable[[str], None]) -> dict[str, Any]:
            log(f"Re-running analysis on existing case {case_id} ({'with LLM analyst' if use_llm else 'deterministic only'}) …")
            summary = analyze_case(case_dir, [], cfg=cfg, use_llm=use_llm, log=log)
            agent = summary.get("agent") or {}
            return {"case_id": case_id, "report": summary.get("report"), "counts": summary.get("counts"),
                    "agent": {"ran": agent.get("ran"), "error": agent.get("error"), "model": agent.get("model"), "steps": agent.get("steps"), "usage": agent.get("usage")}}

        jid = self.jobs.start("analyze", case_id, str(case_dir), job_fn)
        self._json(202, {"job_id": jid, "case_id": case_id})


# ---------------------------------------------------------------------------
# Server factory / CLI runner
# ---------------------------------------------------------------------------
def build_server(host: str = "127.0.0.1", port: int = 8765, cases_root: str | Path | None = None, cfg: Config | None = None, quiet: bool = False) -> ThreadingHTTPServer:
    cfg = cfg or Config.load()
    root = Path(cases_root).expanduser().resolve() if cases_root else Path(cfg.home).expanduser().resolve() / "cases"
    root.mkdir(parents=True, exist_ok=True)
    httpd = ThreadingHTTPServer((host, int(port)), DFIRRequestHandler)
    httpd.registry = CaseRegistry(root, cfg)  # type: ignore[attr-defined]
    httpd.jobs = JobManager()  # type: ignore[attr-defined]
    httpd.base_cfg = cfg  # type: ignore[attr-defined]
    httpd.quiet = quiet  # type: ignore[attr-defined]
    httpd.daemon_threads = True
    return httpd


def _is_loopback(host: str) -> bool:
    if host in {"localhost", "::1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def run_server(args: Any) -> int:
    cfg = Config.load()
    host = args.host or "127.0.0.1"
    port = int(args.port or 8765)
    cases_root = Path(args.cases_dir).expanduser().resolve() if args.cases_dir else Path(cfg.home).expanduser().resolve() / "cases"
    loopback = _is_loopback(host)
    if not loopback and not getattr(args, "allow_remote", False):
        print(f"error: refusing to bind non-loopback host {host!r} without --allow-remote (the web UI has no authentication).", file=sys.stderr)
        return 2
    try:
        httpd = build_server(host=host, port=port, cases_root=cases_root, cfg=cfg, quiet=bool(getattr(args, "quiet", False)))
    except OSError as exc:
        print(f"error: cannot listen on {host}:{port}: {exc}", file=sys.stderr)
        return 1
    actual_port = httpd.server_address[1]
    display_host = "localhost" if loopback else host
    url = f"http://{display_host}:{actual_port}"
    print("")
    print(f"  dfir-agent web interface  v{__version__}")
    print(f"  URL          : {url}")
    print(f"  Cases folder : {cases_root}")
    print(f"  Model        : {cfg.model}  (API key: {'configured via ' + str(cfg.api_key_source) if cfg.api_key else 'NOT CONFIGURED'})")
    print(f"  Bind         : {host}:{actual_port}" + ("" if loopback else "   ⚠ network-exposed, no authentication"))
    print("")
    print("  Open the URL in your browser (on Windows, WSL forwards localhost automatically).")
    print("  Press Ctrl+C to stop.")
    print("", flush=True)
    if getattr(args, "open", False):
        try:
            import webbrowser

            webbrowser.open(url)
        except Exception:
            pass
    try:
        httpd.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        print("\nStopping dfir-agent web interface …")
    finally:
        httpd.server_close()
    return 0


__all__ = ["build_server", "run_server", "render_markdown", "normalize_ui_path", "CaseRegistry", "JobManager", "DFIRRequestHandler"]
