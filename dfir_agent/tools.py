"""Investigation tools exposed to the LLM agent (and usable programmatically).

Every tool is read-only except add_finding / update_finding, which enforce the
evidence-reference gate: a finding cannot cite a row that does not exist.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .config import Config
from .db import CaseDB
from .parsers.memory_parser import locate_volatility, run_vol_plugin
from .utils import json_dumps, json_loads, truncate, utc_now

MAX_TOOL_OUTPUT_CHARS = 26_000


class ToolError(Exception):
    """Raised for invalid tool arguments or expected failures shown to the model."""


def _as_int(value: Any, default: int | None = None) -> int | None:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return int(value)
    try:
        return int(str(value).strip().split(":")[-1].upper().replace("F-", ""))
    except (TypeError, ValueError):
        return default


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return []
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return parsed
            except ValueError:
                pass
        return [x.strip() for x in s.split(",") if x.strip()]
    return [value]


def _clean_val(value: Any, limit: int = 2000) -> Any:
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "…"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return truncate(json_dumps(value), limit)


@dataclass
class CaseContext:
    case_dir: Path
    db: CaseDB
    cfg: Config
    paths: dict[str, Path] = field(default_factory=dict)

    @property
    def artifacts_dir(self) -> Path:
        return self.paths.get("artifacts", self.case_dir / "artifacts")


class ToolRegistry:
    def __init__(self, ctx: CaseContext):
        self.ctx = ctx
        self.db = ctx.db
        self.cfg = ctx.cfg
        self._handlers: dict[str, Callable[[dict[str, Any]], Any]] = {
            "case_overview": self.case_overview,
            "search_evtx": self.search_evtx,
            "get_evtx_event": self.get_evtx_event,
            "query_sql": self.query_sql,
            "search_timeline": self.search_timeline,
            "lookup_entity": self.lookup_entity,
            "search_memory_processes": self.search_memory_processes,
            "list_memory_connections": self.list_memory_connections,
            "list_malfind": self.list_malfind,
            "search_disk_files": self.search_disk_files,
            "search_registry": self.search_registry,
            "get_iocs": self.get_iocs,
            "get_findings": self.get_findings,
            "add_finding": self.add_finding,
            "update_finding": self.update_finding,
            "run_volatility_plugin": self.run_volatility_plugin,
            "read_extracted_file": self.read_extracted_file,
        }
        self.schemas: list[dict[str, Any]] = self._build_schemas()

    # ------------------------------------------------------------------ schema
    def _build_schemas(self) -> list[dict[str, Any]]:
        def tool(name: str, description: str, properties: dict[str, Any] | None = None, required: list[str] | None = None) -> dict[str, Any]:
            params: dict[str, Any] = {"type": "object", "properties": properties or {}}
            if required:
                params["required"] = required
            return {"type": "function", "function": {"name": name, "description": description, "parameters": params}}

        S = {"type": "string"}
        I = {"type": "integer"}
        B = {"type": "boolean"}
        return [
            tool("case_overview", "Case dashboard: evidence status, row counts, top event IDs/channels, suspicious process count, public IOCs, current findings and parser errors. Call this first."),
            tool(
                "search_evtx",
                "Search parsed Windows event log records. Use for logon failures/successes, process creation, services, scheduled tasks, PowerShell, Sysmon, Defender, etc. Returns compact records with evidence refs like evtx:123.",
                {
                    "query": {**S, "description": "Case-insensitive substring matched against summary + all event data fields"},
                    "channel": {**S, "description": "e.g. Security, System, Microsoft-Windows-Sysmon/Operational"},
                    "event_id": {**I, "description": "Single Windows event ID (e.g. 4625)"},
                    "event_ids": {"type": "array", "items": I, "description": "List of event IDs"},
                    "user": {**S, "description": "Substring match on normalized user_name field"},
                    "computer": {**S},
                    "ip": {**S, "description": "Substring match on event data (IP address)"},
                    "start": {**S, "description": "UTC ISO timestamp lower bound"},
                    "end": {**S, "description": "UTC ISO timestamp upper bound"},
                    "order": {"type": "string", "enum": ["asc", "desc"], "description": "Time order, default desc"},
                    "limit": {**I, "description": "Max rows, default 25, max 100"},
                },
            ),
            tool("get_evtx_event", "Fetch one event log record by its numeric ID (without the evtx: prefix), including full EventData and raw XML.", {"id": {**I, "description": "evtx_records id, e.g. 42 for evtx:42"}}, ["id"]),
            tool(
                "query_sql",
                "Run a read-only SELECT/WITH SQL query against the case database (SQLite). Useful for aggregations and pivots not covered by other tools. "
                "Key tables: evtx_records(id,evidence_id,source_file,timestamp,channel,event_id,computer,user_name,record_id,level,provider,summary,data_json,raw_xml); "
                "memory_processes(id,evidence_id,pid,ppid,name,path,cmdline,threads,handles,create_time,source,suspicious,suspicious_reason); "
                "memory_connections(id,evidence_id,pid,process,proto,local_addr,local_port,remote_addr,remote_port,state,created); "
                "memory_malfind(id,evidence_id,pid,process,start_vpn,end_vpn,protection,notes); memory_services(id,evidence_id,pid,name,display_name,state,service_type,binary); "
                "memory_string_hits(id,evidence_id,pattern_id,offset,text); disk_partitions(id,evidence_id,partition_index,slot,start_sector,fs_type); "
                "disk_files(id,evidence_id,partition_id,inode,path,name,size,mode,is_dir,deleted,atime,mtime,ctime,crtime,category,extracted_path,sha256,flags_json); "
                "registry_entries(id,evidence_id,hive,hive_path,key_path,value_name,value_data,value_type,category); "
                "iocs(id,type,value,normalized,is_public,is_common,first_seen,last_seen,occurrence_count); ioc_occurrences(ioc_id,evidence_id,source,ref_table,ref_id,context,seen_at); "
                "findings(id,rule_id,title,description,severity,confidence,category,evidence_refs_json,mitre_json,status,source); timeline(ts,source,kind,summary,entity,ref_table,ref_id,evidence_id); evidence(id,path,sha256,size,kind,subtype,status,error); tool_runs. "
                "json_extract(data_json,'$.Field') works for EventData fields. Only SELECT is permitted; results are capped at 200 rows.",
                {"sql": {**S, "description": "A single SQLite SELECT or WITH ... SELECT statement"}},
                ["sql"],
            ),
            tool(
                "search_timeline",
                "Search the unified timeline (EVTX events, suspicious memory process starts, extracted/suspicious disk files, registry UserAssist executions).",
                {
                    "start": {**S, "description": "UTC ISO lower bound"},
                    "end": {**S, "description": "UTC ISO upper bound"},
                    "keyword": {**S, "description": "Substring match on summary/entity"},
                    "source": {"type": "string", "enum": ["evtx", "memory", "disk", "registry"]},
                    "order": {"type": "string", "enum": ["asc", "desc"]},
                    "limit": {**I, "description": "Default 40, max 150"},
                },
            ),
            tool(
                "lookup_entity",
                "Cross-artifact pivot: search one value (IP, domain, hash, username, process name, file path and so on) across EVTX events, memory processes/connections/malfind/services/strings, disk files, registry values and IOCs. Returns counts and samples with refs.",
                {"value": {**S, "description": "Indicator or keyword to pivot on"}, "limit_per_source": {**I, "description": "Default 8, max 25"}},
                ["value"],
            ),
            tool(
                "search_memory_processes",
                "Search normalized memory processes (pslist/psscan/cmdline). Returns refs like process:12.",
                {"name": {**S}, "pid": {**I}, "suspicious_only": B, "limit": {**I, "description": "Default 40, max 150"}},
            ),
            tool(
                "list_memory_connections",
                "List network connections recovered from memory (netscan / sockstat).",
                {"process": {**S}, "pid": {**I}, "remote": {**S, "description": "Remote address substring"}, "public_only": B, "limit": {**I, "description": "Default 50, max 200"}},
            ),
            tool("list_malfind", "List Volatility malfind hits (private executable memory regions) with refs malfind:ID.", {"process": {**S}, "pid": {**I}, "limit": {**I, "description": "Default 40, max 150"}}),
            tool(
                "search_disk_files",
                "Search filesystem metadata recovered with Sleuth Kit (fls). Filter by path/name substring, category, deleted, inode or extracted status. Categories include webshell, persistence, registry_hive, evtx, suspicious_script, executable_suspicious, sensitive, credential_material, archive_suspicious, browser, other.",
                {
                    "path": {**S}, "name": {**S}, "category": {**S}, "inode": {**S},
                    "deleted_only": B, "extracted_only": B,
                    "limit": {**I, "description": "Default 40, max 150"},
                    "order_by": {"type": "string", "enum": ["mtime", "size", "id"]},
                },
            ),
            tool(
                "search_registry",
                "Search registry values extracted from disk hives or volatile registry data (services, Run keys, UserAssist, USBSTOR, Defender exclusions, scheduled tasks). Categories: run_key, winlogon, appinit, active_setup, service, lsa, session_manager, usb, userassist, defender_exclusion, defender_config, typed_path, scheduled_task, bash_history.",
                {"key_path": {**S}, "value_name": {**S}, "data": {**S}, "category": {**S}, "hive": {**S}, "limit": {**I, "description": "Default 40, max 150"}},
            ),
            tool(
                "get_iocs",
                "List extracted indicators of compromise with occurrence counts and sample contexts. Defaults to public non-common indicators.",
                {"type": {"type": "string", "enum": ["ipv4", "domain", "url", "md5", "sha1", "sha256", "email", "win_path", "unix_path", "registry_key"]}, "value_contains": {**S}, "public_only": B, "include_common": B, "limit": {**I, "description": "Default 40, max 150"}},
            ),
            tool("get_findings", "List findings in the register (open, confirmed and dismissed) with evidence refs. Optionally filter by status or severity.", {"status": {"type": "string", "enum": ["open", "confirmed", "dismissed"]}, "severity": {**S}, "limit": {**I}}),
            tool(
                "add_finding",
                "Add a new evidence-backed finding (source=agent). You MUST cite at least one existing evidence ref (evtx:ID, process:ID, conn:ID, malfind:ID, service:ID, strhit:ID, disk:ID, reg:ID, ioc:ID, tool:ID, evidence:ID). Do not duplicate an existing finding; prefer updating it.",
                {
                    "title": {**S},
                    "description": {**S, "description": "Detailed factual description including what was observed, why it matters, and caveats/false-positive possibilities"},
                    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                    "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                    "category": {**S, "description": "e.g. initial_access, execution, persistence, privilege_escalation, defense_evasion, credential_access, discovery, lateral_movement, collection, command_and_control, exfiltration, impact, correlation"},
                    "evidence_refs": {"type": "array", "items": S, "description": "Evidence refs, e.g. ['evtx:12','process:4']"},
                    "mitre": {"type": "array", "items": S, "description": "ATT&CK technique IDs, e.g. ['T1059.001']"},
                    "recommendation": {**S, "description": "Concrete response/remediation actions"},
                },
                ["title", "description", "severity", "confidence", "evidence_refs"],
            ),
            tool(
                "update_finding",
                "Update or triage an existing finding. Use status='confirmed' after verifying evidence, or 'dismissed' with close_reason for false positives. Only provided fields change. add_evidence_refs appends validated refs.",
                {
                    "finding": {**S, "description": "Finding ID, e.g. 'F-3' or '3'"},
                    "title": {**S}, "description": {**S},
                    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                    "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                    "status": {"type": "string", "enum": ["open", "confirmed", "dismissed"]},
                    "close_reason": {**S}, "recommendation": {**S},
                    "category": {**S},
                    "mitre": {"type": "array", "items": S},
                    "add_evidence_refs": {"type": "array", "items": S},
                },
                ["finding"],
            ),
            tool(
                "run_volatility_plugin",
                "Run an additional read-only Volatility 3 plugin against a memory image when the default profile was insufficient. Returns tabular rows (capped). Examples: windows.pstree.PsTree, windows.dlllist.DllList, windows.handles.Handles, windows.getsids.GetSIDs, windows.privileges.Privs, windows.filescan.FileScan, windows.registry.hivelist.HiveList, windows.hashdump.Hashdump, linux.lsof.Lsof, linux.elfs.Elfs. Optional pids filters supported plugins.",
                {"plugin": {**S, "description": "Fully-qualified plugin name, e.g. windows.privileges.Privs"}, "pids": {"type": "array", "items": I, "description": "Optional PID filter"}, "evidence_id": {**I, "description": "Optional memory evidence id; defaults to first memory image"}},
                ["plugin"],
            ),
            tool("read_extracted_file", "Read a small text preview of an extracted disk file (e.g. web shell, cron file, script). Provide disk_file_id OR path relative to the case directory.", {"disk_file_id": {**I, "description": "disk_files id (disk:ID)"}, "path": {**S}, "max_chars": {**I, "description": "Default 8000, max 30000"}}),
        ]

    # ------------------------------------------------------------------ execute
    def execute(self, name: str, args: dict[str, Any] | None) -> dict[str, Any]:
        handler = self._handlers.get(name)
        if not handler:
            return {"error": f"Unknown tool '{name}'. Available tools: {', '.join(self._handlers)}"}
        if args is None:
            args = {}
        if isinstance(args, str):
            try:
                args = json.loads(args) if args.strip() else {}
            except ValueError as exc:
                return {"error": f"Tool arguments are not valid JSON: {exc}"}
        if not isinstance(args, dict):
            return {"error": "Tool arguments must be a JSON object"}
        started = time.monotonic()
        try:
            result = handler(args)
            payload = {"ok": True, "result": result}
        except ToolError as exc:
            payload = {"error": str(exc)}
        except Exception as exc:  # keep the loop alive
            payload = {"error": f"{type(exc).__name__}: {exc}"}
        text = json_dumps(payload, default=str)
        if len(text) > MAX_TOOL_OUTPUT_CHARS:
            kept = text[: MAX_TOOL_OUTPUT_CHARS - 400]
            payload = {
                "_truncated": True,
                "note": f"Output exceeded {MAX_TOOL_OUTPUT_CHARS} chars and was cut. Narrow your query, lower limit, or query specific rows.",
                "preview": kept,
            }
            text = json_dumps(payload, default=str)
        return {"payload": payload, "text": text, "elapsed_ms": int((time.monotonic() - started) * 1000)}

    # ------------------------------------------------------------------ helpers
    def _rows(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        return self.db.conn.execute(sql, params).fetchall()

    @staticmethod
    def _like(value: str) -> str:
        escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return f"%{escaped}%"

    # ------------------------------------------------------------------ tools
    def case_overview(self, args: dict[str, Any]) -> dict[str, Any]:
        db = self.db
        counts = db.counts_summary()
        case = db.get_case()
        evidence = []
        for ev in db.list_evidence():
            ev_meta = ev.get("metadata") or {}
            stats = ev_meta.get("stats") if isinstance(ev_meta, dict) else {}
            evidence.append(
                {
                    "ref": f"evidence:{ev['id']}",
                    "id": ev["id"],
                    "file": Path(ev["path"]).name,
                    "kind": ev["kind"],
                    "subtype": ev.get("subtype"),
                    "status": ev["status"],
                    "size_bytes": ev["size"],
                    "sha256": ev["sha256"],
                    "error": ev.get("error"),
                    "warnings": (ev_meta.get("warnings") if isinstance(ev_meta, dict) else None) or [],
                    "parser_summary": truncate(json_dumps(stats or {}), 500) if stats else None,
                }
            )
        evtx_channels = self._rows("SELECT channel, COUNT(*) c FROM evtx_records GROUP BY channel ORDER BY c DESC LIMIT 12")
        evtx_ids = self._rows(
            "SELECT event_id, channel, COUNT(*) c FROM evtx_records WHERE event_id IS NOT NULL GROUP BY event_id, channel ORDER BY c DESC LIMIT 18"
        )
        evtx_bounds = self._rows("SELECT MIN(timestamp) lo, MAX(timestamp) hi FROM evtx_records")[0]
        proc_total = db.table_count("memory_processes")
        proc_susp = self._rows("SELECT COUNT(*) c FROM memory_processes WHERE suspicious = 1")[0]["c"]
        mem_bounds = self._rows("SELECT MIN(create_time) lo, MAX(create_time) hi FROM memory_processes")[0]
        conn_total = db.table_count("memory_connections")
        public_conns = 0
        for r in self._rows("SELECT remote_addr FROM memory_connections WHERE remote_addr IS NOT NULL"):
            val = str(r["remote_addr"])
            try:
                import ipaddress

                if ipaddress.ip_address(val.split("%")[0]).is_global:
                    public_conns += 1
            except ValueError:
                pass
        disk_cats = self._rows("SELECT category, COUNT(*) c FROM disk_files GROUP BY category ORDER BY c DESC")
        disk_ext = self._rows("SELECT COUNT(*) c FROM disk_files WHERE extracted_path IS NOT NULL")[0]["c"]
        disk_bounds = self._rows("SELECT MIN(mtime) lo, MAX(mtime) hi FROM disk_files WHERE mtime IS NOT NULL")[0]
        reg_cats = self._rows("SELECT category, COUNT(*) c FROM registry_entries GROUP BY category ORDER BY c DESC LIMIT 20")
        ioc_types = self._rows("SELECT type, COUNT(*) c FROM iocs GROUP BY type ORDER BY c DESC")
        top_iocs = self._rows(
            "SELECT id, type, value, occurrence_count, is_common FROM iocs WHERE is_public = 1 AND is_common = 0 ORDER BY occurrence_count DESC, id LIMIT 18"
        )
        findings = self._rows("SELECT id, title, severity, confidence, status, source, category FROM findings ORDER BY id")
        issues = self._rows(
            "SELECT id, evidence_id, tool, plugin, status, error FROM tool_runs WHERE status IN ('error','timeout','warning','skipped') ORDER BY id DESC LIMIT 25"
        )
        tl = self._rows("SELECT COUNT(*) c, MIN(ts) lo, MAX(ts) hi FROM timeline")[0]
        return {
            "case": {"name": case.get("name"), "status": case.get("status"), "counts": counts},
            "evidence": evidence,
            "evtx": {
                "records": counts["evtx_records"],
                "time_range": [evtx_bounds["lo"], evtx_bounds["hi"]],
                "top_channels": [dict(r) for r in evtx_channels],
                "top_event_ids": [dict(r) for r in evtx_ids],
            },
            "memory": {
                "processes": proc_total,
                "suspicious_processes": proc_susp,
                "process_time_range": [mem_bounds["lo"], mem_bounds["hi"]],
                "connections": conn_total,
                "public_remote_connections": public_conns,
                "malfind_hits": counts["memory_malfind"],
                "services": counts["memory_services"],
                "string_pattern_hits": counts["memory_string_hits"],
            },
            "disk": {
                "filesystems": [dict(r) for r in self._rows("SELECT id, partition_index, slot, start_sector, fs_type FROM disk_partitions ORDER BY id")],
                "files": counts["disk_files"],
                "extracted": disk_ext,
                "categories": [dict(r) for r in disk_cats],
                "mtime_range": [disk_bounds["lo"], disk_bounds["hi"]],
            },
            "registry": {"entries": counts["registry_entries"], "top_categories": [dict(r) for r in reg_cats]},
            "iocs": {
                "total": counts["iocs"],
                "by_type": [dict(r) for r in ioc_types],
                "top_public": [{"ref": f"ioc:{r['id']}", "type": r["type"], "value": r["value"], "occurrences": r["occurrence_count"]} for r in top_iocs],
            },
            "findings": [
                {"ref": f"F-{r['id']}", "title": r["title"], "severity": r["severity"], "confidence": r["confidence"], "status": r["status"], "source": r["source"], "category": r["category"]}
                for r in findings
            ],
            "parser_issues": [
                {"ref": f"tool:{r['id']}", "evidence_id": r["evidence_id"], "tool": r["tool"], "plugin": r["plugin"], "status": r["status"], "error": truncate(r["error"], 260)}
                for r in issues
            ],
            "timeline": {"entries": tl["c"], "range": [tl["lo"], tl["hi"]]},
        }

    def search_evtx(self, args: dict[str, Any]) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        query = str(args.get("query") or "").strip()
        if query:
            clauses.append("(summary LIKE ? ESCAPE '\\' OR data_json LIKE ? ESCAPE '\\' OR raw_xml LIKE ? ESCAPE '\\')")
            like = self._like(query)
            params += [like, like, like]
        if args.get("channel"):
            clauses.append("channel LIKE ? ESCAPE '\\'")
            params.append(self._like(str(args["channel"])))
        eids: list[int] = []
        if args.get("event_id") not in (None, ""):
            parsed = _as_int(args.get("event_id"))
            if parsed is not None:
                eids.append(parsed)
        for x in _as_list(args.get("event_ids")):
            xi = _as_int(x)
            if xi is not None and xi not in eids:
                eids.append(xi)
        if eids:
            clauses.append("event_id IN (" + ",".join("?" for _ in eids) + ")")
            params += eids
        if args.get("user"):
            clauses.append("user_name LIKE ? ESCAPE '\\'")
            params.append(self._like(str(args["user"])))
        if args.get("computer"):
            clauses.append("computer LIKE ? ESCAPE '\\'")
            params.append(self._like(str(args["computer"])))
        if args.get("ip"):
            clauses.append("data_json LIKE ? ESCAPE '\\'")
            params.append(self._like(str(args["ip"])))
        if args.get("start"):
            clauses.append("timestamp >= ?")
            params.append(str(args["start"]))
        if args.get("end"):
            clauses.append("timestamp <= ?")
            params.append(str(args["end"]))
        limit = min(max(_as_int(args.get("limit"), 25) or 25, 1), 100)
        order = "ASC" if str(args.get("order") or "desc").lower() == "asc" else "DESC"
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        total = self.db.conn.execute(f"SELECT COUNT(*) FROM evtx_records{where}", params).fetchone()[0]
        rows = self._rows(f"SELECT * FROM evtx_records{where} ORDER BY timestamp {order}, id {order} LIMIT ?", tuple(params + [limit]))
        out = []
        for r in rows:
            data = json_loads(r["data_json"], default={}) or {}
            out.append(
                {
                    "ref": f"evtx:{r['id']}",
                    "timestamp": r["timestamp"],
                    "channel": r["channel"],
                    "event_id": r["event_id"],
                    "computer": r["computer"],
                    "user": r["user_name"],
                    "summary": r["summary"],
                    "data": {k: _clean_val(v, 1200) for k, v in data.items() if k != "_system"},
                }
            )
        return {"total_matching": total, "returned": len(out), "order": order.lower(), "records": out}

    def get_evtx_event(self, args: dict[str, Any]) -> dict[str, Any]:
        rid = _as_int(args.get("id"))
        if rid is None:
            raise ToolError("Provide numeric id, e.g. 42 (for evtx:42)")
        r = self.db.conn.execute("SELECT * FROM evtx_records WHERE id = ?", (rid,)).fetchone()
        if not r:
            raise ToolError(f"No evtx_records row with id {rid}")
        return {
            "ref": f"evtx:{r['id']}",
            "timestamp": r["timestamp"],
            "channel": r["channel"],
            "event_id": r["event_id"],
            "computer": r["computer"],
            "user": r["user_name"],
            "record_id": r["record_id"],
            "provider": r["provider"],
            "source_file": r["source_file"],
            "summary": r["summary"],
            "data": json_loads(r["data_json"], default={}),
            "raw_xml": truncate(r["raw_xml"] or "", 12000),
        }

    def query_sql(self, args: dict[str, Any]) -> dict[str, Any]:
        sql = str(args.get("sql") or "").strip()
        if not sql:
            raise ToolError("Provide a SELECT query in 'sql'")
        cleaned = sql.rstrip().rstrip(";").strip()
        if ";" in cleaned:
            raise ToolError("Only a single SQL statement is allowed (no semicolons inside the query)")
        if not re.match(r"(?is)^(SELECT|WITH)\b", cleaned):
            raise ToolError("Only read-only SELECT / WITH queries are allowed")
        # Scan keywords only outside quoted literals: a search for the word "update" or "create"
        # inside LIKE '%update%' is a read, not a write statement.
        scrubbed = re.sub(r"'(?:''|[^'])*'", "''", cleaned)
        scrubbed = re.sub(r'"(?:""|[^"])*"', '""', scrubbed)
        if re.search(r"(?i)\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|TRIGGER)\b", scrubbed):
            raise ToolError("Query contains a forbidden keyword outside a string literal; only read-only queries are allowed")
        uri = f"file:{self.db.path}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        try:
            allowed = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
            for extra in ("SQLITE_RECURSIVE",):
                if hasattr(sqlite3, extra):
                    allowed.add(getattr(sqlite3, extra))

            def authorizer(action: int, arg1: Any, arg2: Any, dbname: Any, source: Any) -> int:
                return sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY

            conn.set_authorizer(authorizer)
            deadline = time.monotonic() + 5.0

            def progress() -> int:
                return 1 if time.monotonic() > deadline else 0

            conn.set_progress_handler(progress, 10_000)
            cur = conn.execute(cleaned)
            cols = [d[0] for d in (cur.description or [])]
            rows = cur.fetchmany(201)
            truncated = len(rows) > 200
            rows = rows[:200]
            return {
                "columns": cols,
                "row_count": len(rows),
                "truncated": truncated,
                "rows": [[_clean_val(v, 2000) for v in row] for row in rows],
            }
        except sqlite3.DatabaseError as exc:
            raise ToolError(f"SQL error: {exc}") from exc
        finally:
            conn.close()

    def search_timeline(self, args: dict[str, Any]) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if args.get("start"):
            clauses.append("ts >= ?")
            params.append(str(args["start"]))
        if args.get("end"):
            clauses.append("ts <= ?")
            params.append(str(args["end"]))
        if args.get("source"):
            clauses.append("source = ?")
            params.append(str(args["source"]))
        if args.get("keyword"):
            clauses.append("(summary LIKE ? ESCAPE '\\' OR entity LIKE ? ESCAPE '\\' OR kind LIKE ? ESCAPE '\\')")
            like = self._like(str(args["keyword"]))
            params += [like, like, like]
        limit = min(max(_as_int(args.get("limit"), 40) or 40, 1), 150)
        order = "ASC" if str(args.get("order") or "asc").lower() == "asc" else "DESC"
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        total = self.db.conn.execute(f"SELECT COUNT(*) FROM timeline{where}", params).fetchone()[0]
        rows = self._rows(f"SELECT * FROM timeline{where} ORDER BY ts {order}, id {order} LIMIT ?", tuple(params + [limit]))
        out = []
        for r in rows:
            ref = None
            if r["ref_table"] and r["ref_id"]:
                ref_map = {"evtx": "evtx", "process": "process", "malfind": "malfind", "disk": "disk", "reg": "reg", "tool": "tool", "conn": "conn", "ioc": "ioc", "evidence": "evidence", "strhit": "strhit", "service": "service"}
                if r["ref_table"] in ref_map:
                    ref = f"{ref_map[r['ref_table']]}:{r['ref_id']}"
            out.append({"id": r["id"], "ts": r["ts"], "source": r["source"], "kind": r["kind"], "summary": r["summary"], "entity": r["entity"], "ref": ref})
        return {"total_matching": total, "returned": len(out), "events": out}

    def lookup_entity(self, args: dict[str, Any]) -> dict[str, Any]:
        value = str(args.get("value") or "").strip()
        if len(value) < 2:
            raise ToolError("Provide a value of at least 2 characters")
        lim = min(max(_as_int(args.get("limit_per_source"), 8) or 8, 1), 25)
        like = self._like(value)
        res: dict[str, Any] = {"value": value}

        def section(name: str, sql: str, params: tuple[Any, ...], fmt: Callable[[sqlite3.Row], dict[str, Any]], ref_prefix: str) -> None:
            total = self.db.conn.execute(f"SELECT COUNT(*) FROM ({sql})", params).fetchone()[0]
            rows = self._rows(sql + " LIMIT ?", params + (lim,))
            res[name] = {"total": total, "samples": [fmt(r) for r in rows]}

        section("evtx_records", "SELECT * FROM evtx_records WHERE summary LIKE ? ESCAPE '\\' OR data_json LIKE ? ESCAPE '\\' OR user_name LIKE ? ESCAPE '\\' OR computer LIKE ? ESCAPE '\\' ORDER BY timestamp DESC", (like, like, like, like),
                lambda r: {"ref": f"evtx:{r['id']}", "timestamp": r["timestamp"], "channel": r["channel"], "event_id": r["event_id"], "summary": r["summary"]}, "evtx")
        section("memory_processes", "SELECT * FROM memory_processes WHERE name LIKE ? ESCAPE '\\' OR cmdline LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\' ORDER BY id", (like, like, like),
                lambda r: {"ref": f"process:{r['id']}", "pid": r["pid"], "name": r["name"], "cmdline": truncate(r["cmdline"], 260), "create_time": r["create_time"], "suspicious": bool(r["suspicious"])}, "process")
        section("memory_connections", "SELECT * FROM memory_connections WHERE remote_addr LIKE ? ESCAPE '\\' OR local_addr LIKE ? ESCAPE '\\' OR process LIKE ? ESCAPE '\\' ORDER BY id", (like, like, like),
                lambda r: {"ref": f"conn:{r['id']}", "pid": r["pid"], "process": r["process"], "remote": f"{r['remote_addr']}:{r['remote_port']}", "proto": r["proto"], "state": r["state"], "created": r["created"]}, "conn")
        section("memory_string_hits", "SELECT * FROM memory_string_hits WHERE text LIKE ? ESCAPE '\\' ORDER BY id", (like,),
                lambda r: {"ref": f"strhit:{r['id']}", "pattern_id": r["pattern_id"], "offset": r["offset"], "text": truncate(r["text"], 260)}, "strhit")
        section("memory_malfind", "SELECT * FROM memory_malfind WHERE process LIKE ? ESCAPE '\\' OR notes LIKE ? ESCAPE '\\' ORDER BY id", (like, like),
                lambda r: {"ref": f"malfind:{r['id']}", "pid": r["pid"], "process": r["process"], "protection": r["protection"], "start": r["start_vpn"], "notes": r["notes"]}, "malfind")
        section("memory_services", "SELECT * FROM memory_services WHERE name LIKE ? ESCAPE '\\' OR binary LIKE ? ESCAPE '\\' ORDER BY id", (like, like),
                lambda r: {"ref": f"service:{r['id']}", "pid": r["pid"], "name": r["name"], "state": r["state"], "binary": truncate(r["binary"], 240)}, "service")
        section("disk_files", "SELECT * FROM disk_files WHERE path LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' OR sha256 LIKE ? ESCAPE '\\' ORDER BY id", (like, like, like),
                lambda r: {"ref": f"disk:{r['id']}", "inode": r["inode"], "path": r["path"], "size": r["size"], "deleted": bool(r["deleted"]), "category": r["category"], "mtime": r["mtime"], "extracted_path": r["extracted_path"]}, "disk")
        section("registry_entries", "SELECT * FROM registry_entries WHERE key_path LIKE ? ESCAPE '\\' OR value_name LIKE ? ESCAPE '\\' OR value_data LIKE ? ESCAPE '\\' ORDER BY id", (like, like, like),
                lambda r: {"ref": f"reg:{r['id']}", "hive": r["hive"], "category": r["category"], "key_path": truncate(r["key_path"], 200), "value_name": truncate(r["value_name"], 120), "value_data": truncate(r["value_data"], 240)}, "reg")
        ioc_rows = self._rows("SELECT * FROM iocs WHERE normalized LIKE ? ESCAPE '\\' OR value LIKE ? ESCAPE '\\' ORDER BY occurrence_count DESC LIMIT ?", (like, like, lim))
        ioc_total = self.db.conn.execute("SELECT COUNT(*) FROM iocs WHERE normalized LIKE ? ESCAPE '\\' OR value LIKE ? ESCAPE '\\'", (like, like)).fetchone()[0]
        ioc_samples = []
        for r in ioc_rows:
            occ = self._rows("SELECT source, ref_table, ref_id, context, seen_at, evidence_id FROM ioc_occurrences WHERE ioc_id = ? ORDER BY seen_at LIMIT 6", (r["id"],))
            ioc_samples.append({"ref": f"ioc:{r['id']}", "type": r["type"], "value": r["value"], "occurrences": r["occurrence_count"], "is_public": bool(r["is_public"]), "is_common": bool(r["is_common"]), "occurrence_samples": [dict(o) for o in occ]})
        res["iocs"] = {"total": ioc_total, "samples": ioc_samples}
        return res

    def search_memory_processes(self, args: dict[str, Any]) -> dict[str, Any]:
        clauses, params = [], []
        if args.get("name"):
            clauses.append("(name LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\')")
            params += [self._like(str(args["name"])), self._like(str(args["name"]))]
        if args.get("pid") not in (None, ""):
            clauses.append("pid = ?")
            params.append(_as_int(args.get("pid")))
        if _as_bool(args.get("suspicious_only")):
            clauses.append("suspicious = 1")
        limit = min(max(_as_int(args.get("limit"), 40) or 40, 1), 150)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        total = self.db.conn.execute(f"SELECT COUNT(*) FROM memory_processes{where}", params).fetchone()[0]
        rows = self._rows(f"SELECT * FROM memory_processes{where} ORDER BY suspicious DESC, name, pid LIMIT ?", tuple(params + [limit]))
        return {
            "total_matching": total,
            "processes": [
                {
                    "ref": f"process:{r['id']}", "pid": r["pid"], "ppid": r["ppid"], "name": r["name"], "path": truncate(r["path"], 240),
                    "cmdline": truncate(r["cmdline"], 900), "threads": r["threads"], "handles": r["handles"], "session_id": r["session_id"],
                    "create_time": r["create_time"], "exit_time": r["exit_time"], "source": r["source"], "suspicious": bool(r["suspicious"]),
                    "suspicious_reason": truncate(r["suspicious_reason"], 500),
                }
                for r in rows
            ],
        }

    def list_memory_connections(self, args: dict[str, Any]) -> dict[str, Any]:
        clauses, params = [], []
        if args.get("process"):
            clauses.append("process LIKE ? ESCAPE '\\'")
            params.append(self._like(str(args["process"])))
        if args.get("pid") not in (None, ""):
            clauses.append("pid = ?")
            params.append(_as_int(args.get("pid")))
        if args.get("remote"):
            clauses.append("remote_addr LIKE ? ESCAPE '\\'")
            params.append(self._like(str(args["remote"])))
        limit = min(max(_as_int(args.get("limit"), 50) or 50, 1), 200)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self._rows(f"SELECT * FROM memory_connections{where} ORDER BY remote_addr, remote_port LIMIT ?", tuple(params + [limit]))
        conns = []
        for r in rows:
            if _as_bool(args.get("public_only")):
                import ipaddress

                try:
                    if not ipaddress.ip_address(str(r["remote_addr"] or "").split("%")[0]).is_global:
                        continue
                except ValueError:
                    continue
            conns.append({"ref": f"conn:{r['id']}", "pid": r["pid"], "process": r["process"], "proto": r["proto"], "local": f"{r['local_addr']}:{r['local_port']}", "remote": f"{r['remote_addr']}:{r['remote_port']}", "state": r["state"], "created": r["created"]})
        total = self.db.conn.execute(f"SELECT COUNT(*) FROM memory_connections{where}", params).fetchone()[0]
        return {"total_matching": total, "returned": len(conns), "connections": conns}

    def list_malfind(self, args: dict[str, Any]) -> dict[str, Any]:
        clauses, params = [], []
        if args.get("process"):
            clauses.append("process LIKE ? ESCAPE '\\'")
            params.append(self._like(str(args["process"])))
        if args.get("pid") not in (None, ""):
            clauses.append("pid = ?")
            params.append(_as_int(args.get("pid")))
        limit = min(max(_as_int(args.get("limit"), 40) or 40, 1), 150)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self._rows(f"SELECT * FROM memory_malfind{where} ORDER BY process, pid LIMIT ?", tuple(params + [limit]))
        return {
            "hits": [
                {"ref": f"malfind:{r['id']}", "pid": r["pid"], "process": r["process"], "start_vpn": r["start_vpn"], "end_vpn": r["end_vpn"], "protection": r["protection"], "commit_charge": r["commit_charge"], "notes": r["notes"], "disassembly_preview": truncate(r["disassembly_preview"], 300), "hexdump_preview": truncate(r["hexdump_preview"], 200)}
                for r in rows
            ]
        }

    def search_disk_files(self, args: dict[str, Any]) -> dict[str, Any]:
        clauses, params = [], []
        if args.get("path"):
            clauses.append("path LIKE ? ESCAPE '\\'")
            params.append(self._like(str(args["path"])))
        if args.get("name"):
            clauses.append("name LIKE ? ESCAPE '\\'")
            params.append(self._like(str(args["name"])))
        if args.get("category"):
            clauses.append("category = ?")
            params.append(str(args["category"]).lower())
        if args.get("inode"):
            clauses.append("inode = ?")
            params.append(str(args["inode"]))
        if _as_bool(args.get("deleted_only")):
            clauses.append("deleted = 1")
        if _as_bool(args.get("extracted_only")):
            clauses.append("extracted_path IS NOT NULL")
        limit = min(max(_as_int(args.get("limit"), 40) or 40, 1), 150)
        order_col = {"mtime": "mtime", "size": "size", "id": "id"}.get(str(args.get("order_by") or "mtime"), "mtime")
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        total = self.db.conn.execute(f"SELECT COUNT(*) FROM disk_files{where}", params).fetchone()[0]
        rows = self._rows(f"SELECT * FROM disk_files{where} ORDER BY {order_col} DESC NULLS LAST, id LIMIT ?", tuple(params + [limit]))
        return {
            "total_matching": total,
            "files": [
                {
                    "ref": f"disk:{r['id']}", "inode": r["inode"], "path": r["path"], "size": r["size"], "mode": r["mode"], "is_dir": bool(r["is_dir"]), "deleted": bool(r["deleted"]),
                    "category": r["category"], "uid": r["uid"], "gid": r["gid"], "atime": r["atime"], "mtime": r["mtime"], "ctime": r["ctime"], "crtime": r["crtime"],
                    "extracted_path": r["extracted_path"], "sha256": r["sha256"], "flags": json_loads(r["flags_json"], default=[]) if r["flags_json"] else [],
                }
                for r in rows
            ],
        }

    def search_registry(self, args: dict[str, Any]) -> dict[str, Any]:
        clauses, params = [], []
        for key, col in (("key_path", "key_path"), ("value_name", "value_name"), ("data", "value_data"), ("hive", "hive")):
            if args.get(key):
                clauses.append(f"{col} LIKE ? ESCAPE '\\'")
                params.append(self._like(str(args[key])))
        if args.get("category"):
            clauses.append("category = ?")
            params.append(str(args["category"]).lower())
        limit = min(max(_as_int(args.get("limit"), 40) or 40, 1), 150)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        total = self.db.conn.execute(f"SELECT COUNT(*) FROM registry_entries{where}", params).fetchone()[0]
        rows = self._rows(f"SELECT * FROM registry_entries{where} ORDER BY id LIMIT ?", tuple(params + [limit]))
        return {
            "total_matching": total,
            "entries": [
                {"ref": f"reg:{r['id']}", "hive": r["hive"], "category": r["category"], "key_path": r["key_path"], "value_name": r["value_name"], "value_data": truncate(r["value_data"], 1200), "value_type": r["value_type"]}
                for r in rows
            ],
        }

    def get_iocs(self, args: dict[str, Any]) -> dict[str, Any]:
        clauses, params = ["1=1"], []
        if args.get("type"):
            clauses.append("type = ?")
            params.append(str(args["type"]).lower())
        if args.get("value_contains"):
            clauses.append("(normalized LIKE ? ESCAPE '\\' OR value LIKE ? ESCAPE '\\')")
            like = self._like(str(args["value_contains"]))
            params += [like, like]
        if not _as_bool(args.get("include_common"), False):
            clauses.append("is_common = 0")
        if _as_bool(args.get("public_only"), True):
            clauses.append("is_public = 1")
        limit = min(max(_as_int(args.get("limit"), 40) or 40, 1), 150)
        where = " WHERE " + " AND ".join(clauses)
        by_type = self._rows(f"SELECT type, COUNT(*) c FROM iocs{where} GROUP BY type ORDER BY c DESC", tuple(params))
        total = self.db.conn.execute(f"SELECT COUNT(*) FROM iocs{where}", params).fetchone()[0]
        rows = self._rows(f"SELECT * FROM iocs{where} ORDER BY occurrence_count DESC, id LIMIT ?", tuple(params + [limit]))
        out = []
        for r in rows:
            occ = self._rows("SELECT evidence_id, source, ref_table, ref_id, context, seen_at FROM ioc_occurrences WHERE ioc_id = ? ORDER BY seen_at LIMIT 6", (r["id"],))
            out.append(
                {
                    "ref": f"ioc:{r['id']}", "type": r["type"], "value": r["value"], "occurrences": r["occurrence_count"],
                    "first_seen": r["first_seen"], "last_seen": r["last_seen"], "is_common": bool(r["is_common"]),
                    "samples": [
                        {"source": o["source"], "evidence_id": o["evidence_id"], "ref": f"{o['ref_table']}:{o['ref_id']}" if o["ref_table"] and o["ref_table"] in self.db.REF_TABLES else None, "context": truncate(o["context"], 220), "seen_at": o["seen_at"]}
                        for o in occ
                    ],
                }
            )
        return {"total": total, "by_type": [dict(r) for r in by_type], "returned": len(out), "iocs": out}

    def get_findings(self, args: dict[str, Any]) -> dict[str, Any]:
        clauses, params = ["1=1"], []
        if args.get("status"):
            clauses.append("status = ?")
            params.append(str(args["status"]).lower())
        if args.get("severity"):
            clauses.append("severity = ?")
            params.append(str(args["severity"]).lower())
        limit = min(max(_as_int(args.get("limit"), 80) or 80, 1), 200)
        rows = self._rows(f"SELECT * FROM findings WHERE {' AND '.join(clauses)} ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id LIMIT ?", tuple(params + [limit]))
        out = []
        for r in rows:
            out.append(
                {
                    "ref": f"F-{r['id']}", "title": r["title"], "severity": r["severity"], "confidence": r["confidence"], "status": r["status"],
                    "source": r["source"], "category": r["category"], "rule_id": r["rule_id"], "evidence_refs": json_loads(r["evidence_refs_json"], default=[]),
                    "mitre": json_loads(r["mitre_json"], default=[]), "description": r["description"], "recommendation": r["recommendation"],
                    "close_reason": r["close_reason"],
                }
            )
        return {"returned": len(out), "findings": out}

    def add_finding(self, args: dict[str, Any]) -> dict[str, Any]:
        title = str(args.get("title") or "").strip()
        description = str(args.get("description") or "").strip()
        severity = str(args.get("severity") or "").lower().strip()
        confidence = str(args.get("confidence") or "").lower().strip()
        refs = [str(x).strip() for x in _as_list(args.get("evidence_refs")) if str(x).strip()]
        mitre = [str(x).strip().upper() for x in _as_list(args.get("mitre")) if str(x).strip()]
        category = str(args.get("category") or "general").strip() or "general"
        recommendation = str(args.get("recommendation") or "").strip() or None
        if len(title) < 8:
            raise ToolError("title must be a meaningful description (at least 8 characters)")
        if len(description) < 20:
            raise ToolError("description must explain what was observed and why it matters (at least 20 characters)")
        if severity not in {"critical", "high", "medium", "low", "info"}:
            raise ToolError("severity must be one of: critical, high, medium, low, info")
        if confidence not in {"high", "medium", "low"}:
            raise ToolError("confidence must be one of: high, medium, low")
        if not refs:
            raise ToolError("evidence_refs is required: cite at least one existing row such as evtx:12, process:4, conn:9, disk:22, reg:5, ioc:3, evidence:1, tool:2")
        valid, invalid = self.db.validate_refs(refs)
        if invalid:
            raise ToolError(f"Invalid or nonexistent evidence refs: {invalid}. Use only refs returned by tools (formats: evtx:ID, process:ID, conn:ID, malfind:ID, service:ID, strhit:ID, disk:ID, reg:ID, ioc:ID, tool:ID, evidence:ID).")
        if not valid:
            raise ToolError("No valid evidence refs were supplied")
        for m in mitre:
            if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", m):
                raise ToolError(f"Invalid MITRE technique ID '{m}' (expected e.g. T1059.001)")
        fid = self.db.insert_finding(
            title=title, description=description, severity=severity, confidence=confidence, category=category,
            evidence_refs=valid, mitre=mitre, recommendation=recommendation, source="agent", status="open",
        )
        return {"ref": f"F-{fid}", "finding_id": fid, "status": "open", "validated_refs": valid, "message": f"Finding F-{fid} added with {len(valid)} validated evidence reference(s)."}

    def update_finding(self, args: dict[str, Any]) -> dict[str, Any]:
        fid = _as_int(args.get("finding") if args.get("finding") is not None else args.get("finding_id"))
        if fid is None:
            raise ToolError("Provide 'finding' (e.g. 'F-3' or '3')")
        row = self.db.conn.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone()
        if not row:
            raise ToolError(f"Finding F-{fid} does not exist")
        updates: dict[str, Any] = {}
        if "title" in args and args["title"] is not None:
            if len(str(args["title"]).strip()) < 8:
                raise ToolError("title is too short")
            updates["title"] = str(args["title"]).strip()
        if "description" in args and args["description"] is not None:
            if len(str(args["description"]).strip()) < 20:
                raise ToolError("description is too short")
            updates["description"] = str(args["description"]).strip()
        if "severity" in args and args["severity"] is not None:
            sev = str(args["severity"]).lower().strip()
            if sev not in {"critical", "high", "medium", "low", "info"}:
                raise ToolError("severity must be critical|high|medium|low|info")
            updates["severity"] = sev
        if "confidence" in args and args["confidence"] is not None:
            conf = str(args["confidence"]).lower().strip()
            if conf not in {"high", "medium", "low"}:
                raise ToolError("confidence must be high|medium|low")
            updates["confidence"] = conf
        if "category" in args and args["category"] is not None:
            updates["category"] = str(args["category"]).strip() or row["category"]
        if "recommendation" in args and args["recommendation"] is not None:
            updates["recommendation"] = str(args["recommendation"]).strip()
        if "mitre" in args and args["mitre"] is not None:
            mitre = [str(x).strip().upper() for x in _as_list(args["mitre"]) if str(x).strip()]
            for m in mitre:
                if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", m):
                    raise ToolError(f"Invalid MITRE technique ID '{m}'")
            updates["mitre_json"] = mitre
        add_refs = [str(x).strip() for x in _as_list(args.get("add_evidence_refs")) if str(x).strip()]
        if add_refs:
            valid_new, invalid = self.db.validate_refs(add_refs)
            if invalid:
                raise ToolError(f"Invalid or nonexistent evidence refs: {invalid}")
            existing = json_loads(row["evidence_refs_json"], default=[])
            merged = list(dict.fromkeys(list(existing) + valid_new))
            updates["evidence_refs_json"] = merged
        if "status" in args and args["status"] is not None:
            status = str(args["status"]).lower().strip()
            if status not in {"open", "confirmed", "dismissed"}:
                raise ToolError("status must be open|confirmed|dismissed")
            if status == "dismissed" and not str(args.get("close_reason") or "").strip():
                raise ToolError("Dismissing a finding requires close_reason explaining why it is a false positive / not actionable")
            updates["status"] = status
            if status == "dismissed":
                updates["close_reason"] = str(args.get("close_reason")).strip()
            else:
                # Reopening / confirming clears any stale dismissal reason.
                updates["close_reason"] = None
        elif args.get("close_reason") is not None:
            updates["close_reason"] = str(args.get("close_reason")).strip()
        if not updates:
            raise ToolError("No updatable fields were provided (title, description, severity, confidence, status, close_reason, recommendation, category, mitre, add_evidence_refs)")
        self.db.update_finding_fields(fid, **updates)
        updated = self.db.get_finding(fid)
        return {
            "ref": f"F-{fid}", "updated_fields": sorted(updates.keys()), "finding": {
                "title": updated["title"], "severity": updated["severity"], "confidence": updated["confidence"], "status": updated["status"],
                "evidence_refs": updated["evidence_refs_json"], "mitre": updated["mitre_json"], "close_reason": updated["close_reason"],
            },
        }

    def run_volatility_plugin(self, args: dict[str, Any]) -> dict[str, Any]:
        plugin = str(args.get("plugin") or "").strip()
        if not plugin:
            raise ToolError("Provide plugin, e.g. 'windows.privileges.Privs'")
        allowed = {
            "windows.info.Info", "windows.pslist.PsList", "windows.psscan.PsScan", "windows.pstree.PsTree",
            "windows.cmdline.CmdLine", "windows.netscan.NetScan", "windows.malfind.Malfind", "windows.malware.malfind.Malfind",
            "windows.svcscan.SvcScan", "windows.scheduled_tasks.ScheduledTasks", "windows.dlllist.DllList", "windows.envars.Envars",
            "windows.handles.Handles", "windows.getsids.GetSIDs", "windows.privileges.Privs", "windows.registry.userassist.UserAssist",
            "windows.registry.hivelist.HiveList", "windows.filescan.FileScan", "windows.hashdump.Hashdump", "windows.driverirp.DriverIrp",
            "windows.modules.Modules", "windows.devicetree.DeviceTree", "linux.bash.Bash", "linux.pslist.PsList", "linux.psscan.PsScan",
            "linux.sockstat.Sockstat", "linux.malfind.Malfind", "linux.envars.Envars", "linux.lsmod.Lsmod", "linux.lsof.Lsof",
            "linux.elfs.Elfs", "linux.mountinfo.MountInfo", "linux.library_list.LibraryList",
        }
        if plugin not in allowed:
            raise ToolError(f"Plugin '{plugin}' is not in the read-only follow-up allowlist. Allowed: {', '.join(sorted(allowed))}")
        vol_path = locate_volatility()
        if not vol_path:
            raise ToolError("Volatility 3 CLI ('vol') is not installed in this environment")
        evidence_id = _as_int(args.get("evidence_id"))
        mems = self.db.list_evidence("memory")
        if evidence_id is not None:
            mems = [e for e in mems if int(e["id"]) == evidence_id]
        if not mems:
            raise ToolError("No memory image evidence found in this case")
        ev = mems[0]
        pids = [_as_int(p) for p in _as_list(args.get("pids"))]
        pids = [p for p in pids if p is not None][:10]
        image = ev["path"]
        # Optional pid filtering requires temporarily wrapping the plugin invocation; run directly here.
        import subprocess

        cmd = [vol_path, "-q", "-r", "json", "-f", image]
        if self.cfg.vol_offline:
            cmd.append("--offline")
        cmd.append(plugin)
        if pids:
            cmd += ["--pid"] + [str(p) for p in pids]
        started = time.monotonic()
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=self.cfg.vol_timeout, check=False)
            stdout = proc.stdout.decode("utf-8", "replace")
            stderr = proc.stderr.decode("utf-8", "replace")
            rc = proc.returncode
            timed_out = False
        except subprocess.TimeoutExpired:
            stdout, stderr, rc, timed_out = "", "timeout", None, True
        elapsed = int((time.monotonic() - started) * 1000)
        from .parsers.memory_parser import parse_vol_json

        parsed = None if timed_out else parse_vol_json(stdout)
        rows = parsed or []
        if timed_out or rc != 0 or parsed is None:
            err_lines = [ln.strip() for ln in stderr.splitlines() if ln.strip() and not ln.startswith(("Volatility 3 Framework", "Progress:", "Stacking attempts", "PDB scanning"))]
            err = "timed out" if timed_out else truncate(" | ".join(err_lines[-4:]) or f"plugin failed (rc={rc})", 400)
            self.db.add_tool_run(ev["id"], "volatility3", plugin=plugin, status="timeout" if timed_out else "error", error=err, duration_ms=elapsed)
            hint = " If you supplied pids, this plugin may not support --pid; retry without pids." if pids else ""
            raise ToolError(f"Volatility plugin {plugin} failed: {err}.{hint}")
        out_dir = self.ctx.artifacts_dir / "memory" / f"ev_{ev['id']}"
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_plugin = re.sub(r"[^A-Za-z0-9_.-]+", "_", plugin)
        out_file = out_dir / f"followup_{safe_plugin}.json"
        out_file.write_text(json.dumps(rows, indent=1, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
        tool_id = self.db.add_tool_run(
            ev["id"], "volatility3", plugin=plugin + (" [follow-up]" if True else ""), status="ok",
            duration_ms=elapsed, row_count=len(rows), summary=f"agent follow-up: {len(rows)} rows" + (f" pids={pids}" if pids else ""),
            output_path=str(out_file),
        )
        # Return bounded rows
        cap = 60
        shown = rows[:cap]
        keys = list(shown[0].keys()) if shown else []
        return {
            "ref": f"tool:{tool_id}", "plugin": plugin, "evidence_id": ev["id"], "total_rows": len(rows), "returned_rows": len(shown),
            "truncated": len(rows) > cap, "columns": keys, "rows": [{k: _clean_val(v, 800) for k, v in r.items()} for r in shown],
            "note": f"Full output saved to {out_file.name}; use query_sql or another targeted plugin call for more detail.",
        }

    def read_extracted_file(self, args: dict[str, Any]) -> dict[str, Any]:
        path: Path | None = None
        disk_file_id = _as_int(args.get("disk_file_id") if args.get("disk_file_id") is not None else args.get("file_id"))
        if disk_file_id is not None:
            row = self.db.conn.execute("SELECT id, path, extracted_path, category, sha256 FROM disk_files WHERE id = ?", (disk_file_id,)).fetchone()
            if not row:
                raise ToolError(f"No disk_files row with id {disk_file_id}")
            if not row["extracted_path"]:
                raise ToolError(f"disk:{disk_file_id} ({row['path']}) was not extracted (not high-value or extraction limits were reached)")
            ep = Path(row["extracted_path"])
            path = ep if ep.is_absolute() else self.ctx.case_dir / ep
        elif args.get("path"):
            raw = str(args["path"]).strip()
            if ":" in raw and raw.split(":", 1)[0] == "disk" and raw.split(":", 1)[1].isdigit():
                return self.read_extracted_file({"disk_file_id": int(raw.split(":", 1)[1]), "max_chars": args.get("max_chars")})
            p = Path(raw)
            if p.is_absolute():
                raise ToolError("Absolute paths are not allowed; pass a disk_file_id or a path relative to the case directory")
            path = self.ctx.case_dir / p
        else:
            raise ToolError("Provide disk_file_id (e.g. 12 or 'disk:12') or a relative path")
        if path is None:
            raise ToolError("File not found")
        allowed_roots = [self.ctx.artifacts_dir.resolve(), (self.ctx.case_dir / "artifacts").resolve()]
        try:
            resolved = path.resolve()
        except OSError as exc:
            raise ToolError(f"Cannot resolve path: {exc}") from exc
        if not any(str(resolved).startswith(str(root) + "/") or resolved == root for root in allowed_roots):
            raise ToolError("Access denied: extracted files must live under the case artifacts directory")
        if not resolved.is_file():
            raise ToolError(f"Extracted file does not exist: {path}")
        max_chars = min(max(_as_int(args.get("max_chars"), 8000) or 8000, 200), 30000)
        size = resolved.stat().st_size
        raw = resolved.read_bytes()[: min(size, 512 * 1024)]
        if b"\x00" in raw[:4096]:
            nul_ratio = raw[:4096].count(b"\x00") / min(len(raw[:4096]), 4096)
            if nul_ratio > 0.05:
                # Maybe UTF-16LE text; try decoding before treating as binary.
                decoded16 = raw.decode("utf-16le", "ignore")
                printable = sum(1 for ch in decoded16[:2000] if ch.isprintable() or ch in "\r\n\t")
                if not decoded16 or printable / max(len(decoded16[:2000]), 1) < 0.85:
                    hexpreview = " ".join(f"{b:02x}" for b in raw[:128])
                    return {"binary": True, "size": size, "note": "Binary content; showing first 128 bytes as hex. Use disk file metadata / carve tools for binary analysis.", "hex_preview": hexpreview}
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-16le", "replace") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("latin-1", "replace")
        text = text.replace("\x00", "")
        truncated = len(text) > max_chars or size > len(raw)
        return {"size": size, "binary": False, "truncated": truncated, "content": text[:max_chars]}


def tool_schemas() -> list[dict[str, Any]]:
    """Convenience helper for tests/tooling that only needs the JSON schemas."""
    dummy_ctx = CaseContext(case_dir=Path("."), db=None, cfg=Config())  # type: ignore[arg-type]
    return ToolRegistry(dummy_ctx).schemas
