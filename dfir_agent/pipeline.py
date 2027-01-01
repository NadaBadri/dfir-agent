"""Case orchestration: create/open a case, ingest, parse, detect."""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any, Callable

from .analysis.detections import run_all_detections
from .analysis.ioc import IOCIndex
from .config import Config
from .db import CaseDB
from .intake import expand_evidence_paths, ingest_evidence
from .parsers.disk_parser import parse_disk
from .parsers.evtx_parser import import_evtx_file
from .parsers.memory_parser import parse_memory
from .utils import ensure_dir, json_dumps, slugify, truncate, utc_now

LogFn = Callable[[str], None]


def _noop(_: str) -> None:
    return None


def case_paths(case_dir: str | Path) -> dict[str, Path]:
    root = Path(case_dir).expanduser().resolve()
    return {
        "root": root,
        "db": root / "case.db",
        "artifacts": root / "artifacts",
        "logs": root / "logs",
    }


def create_or_open_case(case_dir: str | Path, name: str | None = None) -> tuple[CaseDB, dict[str, Path]]:
    paths = case_paths(case_dir)
    ensure_dir(paths["root"])
    ensure_dir(paths["artifacts"])
    ensure_dir(paths["logs"])
    db = CaseDB(paths["db"])
    existing = db.get_case()
    case_name = existing.get("name") if existing else (name or "untitled")
    db.ensure_case(case_name, metadata={"created_by": "dfir-agent"})
    if name and (not existing or existing.get("name") in {"", "untitled"}):
        db.update_case(name=name)
    return db, paths


def parse_evidence_item(
    db: CaseDB,
    evidence: dict[str, Any],
    cfg: Config,
    paths: dict[str, Path],
    ioc_index: IOCIndex,
    log: LogFn = _noop,
) -> dict[str, Any]:
    """Parse a single evidence item, updating its status/metadata. Returns stats."""
    eid = int(evidence["id"])
    kind = evidence["kind"]
    path = evidence["path"]
    log(f"Parsing evidence #{eid} [{kind}] {Path(path).name} …")
    meta = evidence.get("metadata") or {}
    if isinstance(meta, str):
        from .utils import json_loads

        meta = json_loads(meta, default={})
    stats: dict[str, Any] = {}
    # Retry path: remove any partial derived rows from an earlier failed/crashed run.
    if evidence.get("status") not in {"ingested"}:
        db.clear_evidence_derived(eid)
    db.update_evidence(eid, status="parsing", error=None)
    try:
        if kind == "evtx":
            stats = import_evtx_file(db, eid, path, ioc_index, source_file=Path(path).name)
            db.conn.commit()
            parsed_n = int(stats.get("parsed", 0))
            db.add_tool_run(
                eid, "evtx_parser", plugin="python-evtx", status="ok" if parsed_n else "warning",
                row_count=parsed_n,
                error=None if parsed_n else truncate(stats.get("fatal_error") or stats.get("first_error") or "no records parsed", 300),
                summary=f"parsed={parsed_n} errors={stats.get('errors', 0)} events={json_dumps(stats.get('event_counts', {}))[:700]}",
            )
            if not parsed_n:
                status = "failed"
                error = truncate(stats.get("fatal_error") or "no EVTX records parsed", 400)
            elif stats.get("errors"):
                status = "completed_with_warnings"
                error = f"{stats.get('errors')} malformed record(s) skipped"
            else:
                status = "completed"
                error = None
            meta.update({"parser": "evtx", "stats": stats})
        elif kind == "memory":
            stats = parse_memory(
                db, eid, path, ioc_index,
                artifacts_dir=paths["artifacts"],
                vol_profile=cfg.vol_profile,
                timeout=cfg.vol_timeout,
                offline=cfg.vol_offline,
                max_string_bytes=cfg.max_string_bytes,
                strings_timeout=cfg.mem_strings_timeout,
                skip_strings=False,
            )
            db.conn.commit()
            info = stats.pop("info", {}) or {}
            warnings = stats.get("warnings") or []
            scan = stats.get("string_scan") or {}
            no_vol = any("Volatility 3 CLI" in w for w in warnings) or not any(p.get("rows", 0) > 0 for p in stats.get("plugins", []))
            status = "completed_with_warnings" if warnings else "completed"
            error = truncate("; ".join(warnings[:6]), 500) if warnings else None
            if no_vol and scan.get("error") and "strings" in str(scan.get("error", "")).lower():
                status = "failed"
                error = truncate(error or str(scan.get("error")), 500)
            meta.update({"parser": "memory", "stats": stats, "os_info": info, "warnings": warnings})
        elif kind == "disk":
            stats = parse_disk(
                db, eid, path, ioc_index,
                artifacts_dir=paths["artifacts"],
                subtype=evidence.get("subtype"),
                max_files=cfg.max_disk_files,
                max_extract_bytes=cfg.max_extract_bytes,
                keep_cache=cfg.ewf_keep_cache,
            )
            db.conn.commit()
            warnings = stats.get("warnings") or []
            if not stats.get("filesystems"):
                status = "failed"
                error = truncate("; ".join(warnings[:4]) or "no supported filesystem/partition could be parsed", 500)
            elif warnings:
                status = "completed_with_warnings"
                error = truncate("; ".join(warnings[:6]), 500)
            else:
                status = "completed"
                error = None
            meta.update({"parser": "disk", "stats": stats, "warnings": warnings})
        else:
            raise ValueError(f"unsupported evidence kind: {kind}")
    except Exception as exc:  # failure of one artifact must not kill the case
        db.conn.rollback()
        status = "failed"
        error = f"{type(exc).__name__}: {truncate(str(exc), 450)}"
        meta.update({"parser": kind, "error": error})
        db.add_tool_run(eid, "pipeline", plugin=kind, status="error", error=error)
    db.update_evidence(eid, status=status, error=error, metadata_json=meta, completed_at=utc_now() if status != "failed" else None)
    log(f"  → evidence #{eid}: {status}" + (f" ({error})" if error else ""))
    stats["status"] = status
    stats["error"] = error
    return stats


def parse_pending_evidence(
    db: CaseDB,
    cfg: Config,
    paths: dict[str, Path],
    *,
    evidence_ids: list[int] | None = None,
    log: LogFn = _noop,
) -> list[dict[str, Any]]:
    """Parse all evidence not already completed (or the specified IDs)."""
    ioc_index = IOCIndex(db)
    results: list[dict[str, Any]] = []
    for ev in db.list_evidence():
        if evidence_ids is not None and int(ev["id"]) not in evidence_ids:
            continue
        status = ev.get("status")
        completed_ok = status in {"completed", "completed_with_warnings"}
        if completed_ok and (evidence_ids is None or int(ev["id"]) not in evidence_ids):
            continue
        if completed_ok and evidence_ids is not None:
            # Explicit re-parse requested? Keep completed results unless failed; skip to avoid destructive reruns.
            continue
        stats = parse_evidence_item(db, ev, cfg, paths, ioc_index, log=log)
        results.append({"evidence_id": ev["id"], "kind": ev["kind"], **stats})
    ioc_index.commit()
    return results


def detect(db: CaseDB, log: LogFn = _noop) -> dict[str, int]:
    log("Running deterministic detections and cross-artifact correlation …")
    results = run_all_detections(db)
    failed = [k for k, v in results.items() if v < 0]
    total = db.table_count("findings")
    log(f"  → {total} finding(s) in register" + (f"; rule errors: {', '.join(failed)}" if failed else ""))
    return results


def merge_evidence_hashes(db: CaseDB, case_dir: Path) -> None:
    """No-op placeholder for future manifest enrichment; kept for API stability."""
    return None


def analyze_case(
    case_dir: str | Path,
    evidence_paths: list[str],
    *,
    cfg: Config,
    case_name: str | None = None,
    kind_override: str | None = None,
    kind_overrides: dict[str, str] | None = None,
    use_llm: bool = True,
    log: LogFn = _noop,
) -> dict[str, Any]:
    """Ingest → parse → detect → (agent) → report. Returns a summary dict."""
    from .agent import run_agent
    from .report import assemble_and_write_report, write_case_exports

    db, paths = create_or_open_case(case_dir, name=case_name)
    try:
        if evidence_paths:
            expanded = [str(p) for p in expand_evidence_paths(evidence_paths)]
            if log:
                log(f"Ingesting {len(expanded)} evidence path(s) …")
            ingest_results = ingest_evidence(
                db, expanded, kind_override=kind_override, kind_overrides=kind_overrides, log=log
            )
            for r in ingest_results:
                if r.get("error"):
                    log(f"  ! {r['path']}: {r['error']}")
        else:
            ingest_results = []
        parse_results = parse_pending_evidence(db, cfg, paths, log=log)
        detection_results = detect(db, log=log)
        agent_result: dict[str, Any] = {"ran": False}
        if use_llm:
            agent_result = run_agent(db, cfg, paths, log=log)
        else:
            log("LLM analysis disabled (--no-llm); producing deterministic report")
            db.update_case(status="analyzed_deterministic")
        report_paths = assemble_and_write_report(db, paths, cfg, agent_result=agent_result)
        exports = write_case_exports(db, paths, cfg, agent_result=agent_result)
        summary = {
            "case_dir": str(paths["root"]),
            "ingest": ingest_results,
            "parse": parse_results,
            "detections": detection_results,
            "agent": agent_result,
            "report": str(report_paths["report"]),
            "exports": {k: str(v) for k, v in exports.items()},
            "counts": db.counts_summary(),
        }
        return summary
    finally:
        db.close()
