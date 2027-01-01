"""SQLite case database: schema, state transitions, evidence-reference validation."""
from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Iterable

from .utils import json_dumps, json_loads, utc_now

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'created',
    agent_report TEXT,
    metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL DEFAULT 1 REFERENCES cases(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('evtx', 'memory', 'disk')),
    subtype TEXT,
    status TEXT NOT NULL DEFAULT 'ingested',
    error TEXT,
    metadata_json TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    UNIQUE (sha256, kind)
);

CREATE TABLE IF NOT EXISTS evtx_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    source_file TEXT,
    timestamp TEXT,
    channel TEXT,
    event_id INTEGER,
    computer TEXT,
    user_name TEXT,
    record_id TEXT,
    level TEXT,
    provider TEXT,
    summary TEXT,
    data_json TEXT,
    raw_xml TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evtx_ts ON evtx_records(timestamp);
CREATE INDEX IF NOT EXISTS idx_evtx_event ON evtx_records(event_id);
CREATE INDEX IF NOT EXISTS idx_evtx_channel ON evtx_records(channel);
CREATE INDEX IF NOT EXISTS idx_evtx_evidence ON evtx_records(evidence_id);

CREATE TABLE IF NOT EXISTS timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL DEFAULT 1,
    evidence_id INTEGER,
    ts TEXT,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    summary TEXT,
    entity TEXT,
    ref_table TEXT,
    ref_id INTEGER,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_timeline_ts ON timeline(ts);
CREATE INDEX IF NOT EXISTS idx_timeline_source ON timeline(source);
CREATE INDEX IF NOT EXISTS idx_timeline_evidence ON timeline(evidence_id);

CREATE TABLE IF NOT EXISTS memory_processes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    pid INTEGER,
    ppid INTEGER,
    name TEXT,
    path TEXT,
    cmdline TEXT,
    threads INTEGER,
    handles INTEGER,
    session_id INTEGER,
    wow64 INTEGER,
    create_time TEXT,
    exit_time TEXT,
    source TEXT,
    suspicious INTEGER NOT NULL DEFAULT 0,
    suspicious_reason TEXT,
    raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_memproc_name ON memory_processes(name);
CREATE INDEX IF NOT EXISTS idx_memproc_pid ON memory_processes(pid);
CREATE INDEX IF NOT EXISTS idx_memproc_evidence ON memory_processes(evidence_id);

CREATE TABLE IF NOT EXISTS memory_connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    pid INTEGER,
    process TEXT,
    proto TEXT,
    local_addr TEXT,
    local_port INTEGER,
    remote_addr TEXT,
    remote_port INTEGER,
    state TEXT,
    created TEXT,
    raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_memconn_pid ON memory_connections(pid);
CREATE INDEX IF NOT EXISTS idx_memconn_remote ON memory_connections(remote_addr);
CREATE INDEX IF NOT EXISTS idx_memconn_evidence ON memory_connections(evidence_id);

CREATE TABLE IF NOT EXISTS memory_malfind (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    pid INTEGER,
    process TEXT,
    start_vpn TEXT,
    end_vpn TEXT,
    protection TEXT,
    commit_charge TEXT,
    hexdump_preview TEXT,
    disassembly_preview TEXT,
    notes TEXT,
    raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_memmal_evidence ON memory_malfind(evidence_id);

CREATE TABLE IF NOT EXISTS memory_services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    pid INTEGER,
    name TEXT,
    display_name TEXT,
    state TEXT,
    service_type TEXT,
    binary TEXT,
    raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_memsvc_evidence ON memory_services(evidence_id);

CREATE TABLE IF NOT EXISTS memory_string_hits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    pattern_id TEXT NOT NULL,
    offset INTEGER,
    text TEXT
);
CREATE INDEX IF NOT EXISTS idx_memstr_evidence ON memory_string_hits(evidence_id);

CREATE TABLE IF NOT EXISTS disk_partitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    partition_index INTEGER,
    slot TEXT,
    start_sector INTEGER,
    length_sectors INTEGER,
    description TEXT,
    fs_type TEXT,
    fs_offset_sectors INTEGER NOT NULL DEFAULT 0,
    raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_part_evidence ON disk_partitions(evidence_id);

CREATE TABLE IF NOT EXISTS disk_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    partition_id INTEGER REFERENCES disk_partitions(id) ON DELETE CASCADE,
    fs_offset INTEGER NOT NULL DEFAULT 0,
    inode TEXT,
    path TEXT NOT NULL,
    name TEXT,
    size INTEGER,
    mode TEXT,
    is_dir INTEGER NOT NULL DEFAULT 0,
    deleted INTEGER NOT NULL DEFAULT 0,
    uid INTEGER,
    gid INTEGER,
    atime TEXT,
    mtime TEXT,
    ctime TEXT,
    crtime TEXT,
    category TEXT,
    extracted_path TEXT,
    sha256 TEXT,
    flags_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_diskfile_evidence ON disk_files(evidence_id);
CREATE INDEX IF NOT EXISTS idx_diskfile_path ON disk_files(path);
CREATE INDEX IF NOT EXISTS idx_diskfile_inode ON disk_files(inode);
CREATE INDEX IF NOT EXISTS idx_diskfile_category ON disk_files(category);

CREATE TABLE IF NOT EXISTS registry_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    hive TEXT,
    hive_path TEXT,
    key_path TEXT,
    value_name TEXT,
    value_data TEXT,
    value_type TEXT,
    category TEXT,
    raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_reg_evidence ON registry_entries(evidence_id);
CREATE INDEX IF NOT EXISTS idx_reg_category ON registry_entries(category);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL DEFAULT 1,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    normalized TEXT NOT NULL,
    is_public INTEGER NOT NULL DEFAULT 0,
    is_common INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT,
    last_seen TEXT,
    occurrence_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE (case_id, type, normalized)
);
CREATE INDEX IF NOT EXISTS idx_ioc_value ON iocs(normalized);

CREATE TABLE IF NOT EXISTS ioc_occurrences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    evidence_id INTEGER,
    source TEXT NOT NULL,
    ref_table TEXT,
    ref_id INTEGER,
    context TEXT,
    seen_at TEXT,
    UNIQUE (ioc_id, ref_table, ref_id)
);
CREATE INDEX IF NOT EXISTS idx_iococc_ioc ON ioc_occurrences(ioc_id);
CREATE INDEX IF NOT EXISTS idx_iococc_evidence ON ioc_occurrences(evidence_id);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL DEFAULT 1,
    rule_id TEXT,
    entity_key TEXT,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    confidence TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    category TEXT,
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    mitre_json TEXT NOT NULL DEFAULT '[]',
    recommendation TEXT,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'confirmed', 'dismissed')),
    source TEXT NOT NULL DEFAULT 'rule',
    close_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_rule
    ON findings(case_id, rule_id, entity_key) WHERE rule_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS tool_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER REFERENCES evidence(id) ON DELETE CASCADE,
    tool TEXT NOT NULL,
    plugin TEXT,
    status TEXT NOT NULL DEFAULT 'ok',
    error TEXT,
    duration_ms INTEGER,
    row_count INTEGER,
    summary TEXT,
    output_path TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_toolruns_evidence ON tool_runs(evidence_id);

CREATE TABLE IF NOT EXISTS agent_steps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL DEFAULT 1,
    step INTEGER NOT NULL,
    kind TEXT NOT NULL,
    tool_name TEXT,
    args_json TEXT,
    result_preview TEXT,
    latency_ms INTEGER,
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    cost REAL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agentsteps_case ON agent_steps(case_id, step);
"""


class CaseDB:
    """Thin data-access layer around a case's SQLite database."""

    def __init__(self, path: str | os.PathLike[str]):
        self._memory = str(path) == ":memory:"
        self.path = Path(":memory:") if self._memory else Path(path)
        if not self._memory:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(":memory:" if self._memory else str(self.path), timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        if not self._memory:
            self.conn.execute("PRAGMA journal_mode = WAL")
            self.conn.execute("PRAGMA synchronous = NORMAL")
        self.init_schema()

    def close(self) -> None:
        try:
            if not self._memory:
                # Fold the WAL back into case.db so copying the case directory cannot lose recent rows.
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    def __enter__(self) -> "CaseDB":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def init_schema(self) -> None:
        self.conn.executescript(SCHEMA)
        self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        self.conn.commit()

    # ------------------------------------------------------------------ case
    def ensure_case(self, name: str, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        row = self.conn.execute("SELECT * FROM cases WHERE id = 1").fetchone()
        now = utc_now()
        if row is None:
            self.conn.execute(
                "INSERT INTO cases (id, name, created_at, updated_at, status, metadata_json) VALUES (1, ?, ?, ?, 'created', ?)",
                (name, now, now, json_dumps(metadata or {})),
            )
            self.conn.commit()
        elif name and row["name"] not in ("", "untitled"):
            pass
        return self.get_case()

    def get_case(self) -> dict[str, Any]:
        row = self.conn.execute("SELECT * FROM cases WHERE id = 1").fetchone()
        return self._row_with_json(dict(row), ["metadata_json"]) if row else {}

    def update_case(self, **fields: Any) -> None:
        allowed = {"name", "status", "agent_report", "metadata_json"}
        sets, vals = [], []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key == "metadata_json" and not isinstance(value, str):
                value = json_dumps(value)
            sets.append(f"{key} = ?")
            vals.append(value)
        sets.append("updated_at = ?")
        vals.append(utc_now())
        self.conn.execute(f"UPDATE cases SET {', '.join(sets)} WHERE id = 1", vals)
        self.conn.commit()

    # -------------------------------------------------------------- evidence
    def add_evidence(
        self,
        *,
        path: str,
        sha256: str,
        size: int,
        kind: str,
        subtype: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[int, bool]:
        """Register evidence. Returns (id, created). Existing hash+kind is reused."""
        row = self.conn.execute(
            "SELECT id FROM evidence WHERE sha256 = ? AND kind = ?", (sha256, kind)
        ).fetchone()
        if row:
            return int(row["id"]), False
        cur = self.conn.execute(
            "INSERT INTO evidence (path, sha256, size, kind, subtype, status, metadata_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, 'ingested', ?, ?)",
            (path, sha256, size, kind, subtype, json_dumps(metadata or {}), utc_now()),
        )
        self.conn.commit()
        return int(cur.lastrowid), True

    def update_evidence(self, evidence_id: int, **fields: Any) -> None:
        allowed = {"status", "error", "subtype", "metadata_json", "completed_at", "path"}
        sets, vals = [], []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key == "metadata_json" and not isinstance(value, str):
                value = json_dumps(value)
            sets.append(f"{key} = ?")
            vals.append(value)
        if not sets:
            return
        vals.append(evidence_id)
        self.conn.execute(f"UPDATE evidence SET {', '.join(sets)} WHERE id = ?", vals)
        self.conn.commit()

    def get_evidence(self, evidence_id: int) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        return self._evidence_row(dict(row)) if row else None

    def list_evidence(self, kind: str | None = None) -> list[dict[str, Any]]:
        if kind:
            rows = self.conn.execute("SELECT * FROM evidence WHERE kind = ? ORDER BY id", (kind,)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM evidence ORDER BY id").fetchall()
        return [self._evidence_row(dict(r)) for r in rows]

    def _evidence_row(self, row: dict[str, Any]) -> dict[str, Any]:
        """Parse metadata_json and expose it under both ``metadata_json`` and ``metadata``.

        Callers across the pipeline/report/prompts/UI use ``ev["metadata"]``; keeping one alias here
        avoids silently losing parse statistics and warnings.
        """
        self._row_with_json(row, ["metadata_json"])
        meta = row.get("metadata_json")
        row["metadata"] = meta if isinstance(meta, dict) else {}
        return row

    def clear_evidence_derived(self, evidence_id: int) -> None:
        """Remove parsed rows for one artifact before a retry/re-parse."""
        for table in (
            "evtx_records",
            "memory_processes",
            "memory_connections",
            "memory_malfind",
            "memory_services",
            "memory_string_hits",
            "disk_files",
            "disk_partitions",
            "registry_entries",
            "timeline",
            "tool_runs",
        ):
            self.conn.execute(f"DELETE FROM {table} WHERE evidence_id = ?", (evidence_id,))
        self.conn.execute("DELETE FROM ioc_occurrences WHERE evidence_id = ?", (evidence_id,))
        self.recompute_ioc_counts(commit=False)
        self.conn.commit()

    def recompute_ioc_counts(self, commit: bool = True) -> None:
        self.conn.execute(
            "UPDATE iocs SET occurrence_count = "
            "(SELECT COUNT(*) FROM ioc_occurrences o WHERE o.ioc_id = iocs.id)"
        )
        self.conn.execute(
            "DELETE FROM iocs WHERE occurrence_count = 0"
        )
        self.conn.execute(
            "UPDATE iocs SET first_seen = (SELECT MIN(seen_at) FROM ioc_occurrences o WHERE o.ioc_id = iocs.id), "
            "last_seen = (SELECT MAX(seen_at) FROM ioc_occurrences o WHERE o.ioc_id = iocs.id)"
        )
        if commit:
            self.conn.commit()

    # ------------------------------------------------------------- tool runs
    def add_tool_run(
        self,
        evidence_id: int | None,
        tool: str,
        *,
        plugin: str | None = None,
        status: str = "ok",
        error: str | None = None,
        duration_ms: int | None = None,
        row_count: int | None = None,
        summary: str | None = None,
        output_path: str | None = None,
    ) -> int:
        cur = self.conn.execute(
            "INSERT INTO tool_runs (evidence_id, tool, plugin, status, error, duration_ms, row_count, summary, output_path, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (evidence_id, tool, plugin, status, error, duration_ms, row_count, summary, output_path, utc_now()),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def list_tool_runs(self, evidence_id: int | None = None) -> list[dict[str, Any]]:
        if evidence_id is None:
            rows = self.conn.execute("SELECT * FROM tool_runs ORDER BY id").fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM tool_runs WHERE evidence_id = ? ORDER BY id", (evidence_id,)).fetchall()
        return [dict(r) for r in rows]

    # -------------------------------------------------------------- timeline
    def add_timeline(
        self,
        *,
        evidence_id: int | None,
        ts: str | None,
        source: str,
        kind: str,
        summary: str,
        entity: str | None = None,
        ref_table: str | None = None,
        ref_id: int | None = None,
    ) -> int:
        cur = self.conn.execute(
            "INSERT INTO timeline (case_id, evidence_id, ts, source, kind, summary, entity, ref_table, ref_id, created_at) "
            "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (evidence_id, ts, source, kind, summary, entity, ref_table, ref_id, utc_now()),
        )
        return int(cur.lastrowid)

    # -------------------------------------------------------------- findings
    def insert_finding(
        self,
        *,
        title: str,
        description: str,
        severity: str,
        confidence: str,
        category: str = "general",
        evidence_refs: Iterable[str] = (),
        mitre: Iterable[str] = (),
        recommendation: str | None = None,
        status: str = "open",
        source: str = "agent",
        rule_id: str | None = None,
        entity_key: str | None = None,
        close_reason: str | None = None,
    ) -> int:
        now = utc_now()
        cur = self.conn.execute(
            "INSERT INTO findings (case_id, rule_id, entity_key, title, description, severity, confidence, category, "
            "evidence_refs_json, mitre_json, recommendation, status, source, close_reason, created_at, updated_at) "
            "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                rule_id,
                entity_key,
                title,
                description,
                severity,
                confidence,
                category,
                json_dumps(list(evidence_refs)),
                json_dumps(list(mitre)),
                recommendation,
                status,
                source,
                close_reason,
                now,
                now,
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def upsert_rule_finding(
        self,
        *,
        rule_id: str,
        entity_key: str,
        title: str,
        description: str,
        severity: str,
        confidence: str,
        category: str,
        evidence_refs: Iterable[str],
        mitre: Iterable[str] = (),
        recommendation: str | None = None,
    ) -> int:
        """Create or refresh a deterministic rule finding without clobbering analyst status."""
        existing = self.conn.execute(
            "SELECT id, status FROM findings WHERE case_id = 1 AND rule_id = ? AND entity_key = ?",
            (rule_id, entity_key),
        ).fetchone()
        if existing:
            fid = int(existing["id"])
            if existing["status"] == "open":
                self.conn.execute(
                    "UPDATE findings SET title = ?, description = ?, severity = ?, confidence = ?, category = ?, "
                    "evidence_refs_json = ?, mitre_json = ?, recommendation = ?, updated_at = ? WHERE id = ?",
                    (
                        title,
                        description,
                        severity,
                        confidence,
                        category,
                        json_dumps(list(evidence_refs)),
                        json_dumps(list(mitre)),
                        recommendation,
                        utc_now(),
                        fid,
                    ),
                )
                self.conn.commit()
            return fid
        return self.insert_finding(
            title=title,
            description=description,
            severity=severity,
            confidence=confidence,
            category=category,
            evidence_refs=evidence_refs,
            mitre=mitre,
            recommendation=recommendation,
            source="rule",
            rule_id=rule_id,
            entity_key=entity_key,
        )

    def get_finding(self, finding_id: int) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return self._row_with_json(dict(row), ["evidence_refs_json", "mitre_json"]) if row else None

    def list_findings(self, status: str | None = None) -> list[dict[str, Any]]:
        if status:
            rows = self.conn.execute(
                "SELECT * FROM findings WHERE case_id = 1 AND status = ? ORDER BY id", (status,)
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM findings WHERE case_id = 1 ORDER BY id").fetchall()
        out = []
        for r in rows:
            d = self._row_with_json(dict(r), ["evidence_refs_json", "mitre_json"])
            d["ref"] = f"F-{d['id']}"
            out.append(d)
        return out

    def update_finding_fields(self, finding_id: int, **fields: Any) -> None:
        allowed = {
            "title",
            "description",
            "severity",
            "confidence",
            "category",
            "evidence_refs_json",
            "mitre_json",
            "recommendation",
            "status",
            "close_reason",
        }
        sets, vals = [], []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key in {"evidence_refs_json", "mitre_json"} and not isinstance(value, str):
                value = json_dumps(value)
            sets.append(f"{key} = ?")
            vals.append(value)
        if not sets:
            return
        sets.append("updated_at = ?")
        vals.append(utc_now())
        vals.append(finding_id)
        self.conn.execute(f"UPDATE findings SET {', '.join(sets)} WHERE id = ?", vals)
        self.conn.commit()

    # ------------------------------------------------------- reference gate
    REF_TABLES = {
        "evtx": "evtx_records",
        "process": "memory_processes",
        "conn": "memory_connections",
        "malfind": "memory_malfind",
        "service": "memory_services",
        "strhit": "memory_string_hits",
        "disk": "disk_files",
        "reg": "registry_entries",
        "ioc": "iocs",
        "tool": "tool_runs",
        "evidence": "evidence",
    }

    def validate_refs(self, refs: Iterable[str]) -> tuple[list[str], list[str]]:
        """Split refs into (valid, invalid). A ref is '<kind>:<integer-id>'."""
        valid: list[str] = []
        invalid: list[str] = []
        for raw in refs:
            ref = str(raw).strip()
            if ":" not in ref:
                invalid.append(ref)
                continue
            kind, _, ident = ref.partition(":")
            table = self.REF_TABLES.get(kind.strip().lower())
            if not table or not ident.strip().isdigit():
                invalid.append(ref)
                continue
            exists = self.conn.execute(
                f"SELECT 1 FROM {table} WHERE id = ?", (int(ident),)
            ).fetchone()
            if exists:
                valid.append(f"{kind.strip().lower()}:{int(ident)}")
            else:
                invalid.append(ref)
        # stable de-duplication
        valid = list(dict.fromkeys(valid))
        invalid = list(dict.fromkeys(invalid))
        return valid, invalid

    # ------------------------------------------------------------ statistics
    def table_count(self, table: str) -> int:
        allowed = {
            "evtx_records",
            "timeline",
            "memory_processes",
            "memory_connections",
            "memory_malfind",
            "memory_services",
            "memory_string_hits",
            "disk_partitions",
            "disk_files",
            "registry_entries",
            "iocs",
            "ioc_occurrences",
            "findings",
            "tool_runs",
            "agent_steps",
            "evidence",
        }
        if table not in allowed:
            return 0
        return int(self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])

    def counts_summary(self) -> dict[str, int]:
        return {
            table: self.table_count(table)
            for table in (
                "evidence",
                "evtx_records",
                "memory_processes",
                "memory_connections",
                "memory_malfind",
                "memory_services",
                "memory_string_hits",
                "disk_partitions",
                "disk_files",
                "registry_entries",
                "iocs",
                "findings",
                "tool_runs",
                "timeline",
            )
        }

    @staticmethod
    def _row_with_json(row: dict[str, Any], json_fields: Iterable[str]) -> dict[str, Any]:
        for key in json_fields:
            if key in row and isinstance(row[key], str):
                row[key] = json_loads(row[key], default={} if key == "metadata_json" else [])
            elif key in row and row[key] is None and key != "metadata_json":
                row[key] = []
        return row
