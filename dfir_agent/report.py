"""Deterministic report assembly, exports, IOC/Finding registers and manifest."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from . import __version__
from .config import Config
from .db import CaseDB
from .utils import human_size, json_loads, sha256_file, truncate, utc_now, write_json

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

MITRE_NAMES = {
    "T1003": "OS Credential Dumping",
    "T1003.001": "LSASS Memory",
    "T1003.003": "NTDS",
    "T1014": "Rootkit",
    "T1021": "Remote Services",
    "T1021.001": "Remote Desktop Protocol",
    "T1021.002": "SMB/Windows Admin Shares",
    "T1021.006": "Windows Remote Management",
    "T1027": "Obfuscated Files or Information",
    "T1027.002": "Software Packing",
    "T1036": "Masquerading",
    "T1053.003": "Cron",
    "T1053.005": "Scheduled Task",
    "T1055": "Process Injection",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "PowerShell",
    "T1059.004": "Unix Shell",
    "T1070.001": "Clear Windows Event Logs",
    "T1071": "Application Layer Protocol",
    "T1078": "Valid Accounts",
    "T1078.002": "Domain Accounts",
    "T1098": "Account Manipulation",
    "T1098.002": "Additional Email Delegate Permissions",
    "T1098.004": "SSH Authorized Keys",
    "T1105": "Ingress Tool Transfer",
    "T1110": "Brute Force",
    "T1110.001": "Password Guessing",
    "T1110.003": "Password Spraying",
    "T1136.001": "Local Account",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1197": "BITS Jobs",
    "T1204": "User Execution",
    "T1218": "System Binary Proxy Execution",
    "T1490": "Inhibit System Recovery",
    "T1505.003": "Web Shell",
    "T1543.002": "Systemd Service",
    "T1543.003": "Windows Service",
    "T1546": "Event Triggered Execution",
    "T1546.004": "Unix Shell Configuration Modification",
    "T1546.010": "AppInit DLLs",
    "T1547": "Boot or Logon Autostart Execution",
    "T1547.001": "Registry Run Keys / Startup Folder",
    "T1547.004": "Winlogon Helper DLL",
    "T1547.014": "Active Setup",
    "T1552": "Unsecured Credentials",
    "T1556": "Modify Authentication Process",
    "T1558.003": "Kerberoasting",
    "T1562.001": "Disable or Modify Tools",
    "T1562.006": "Indicator Blocking",
    "T1571": "Non-Standard Port",
    "T1588.002": "Tool Acquisition",
}


def _md_escape(text: Any) -> str:
    s = "" if text is None else str(text)
    return s.replace("|", "\\|").replace("\n", " ").strip()


def _refs(f: dict[str, Any], limit: int | None = None) -> list[str]:
    refs = f.get("evidence_refs_json") or []
    return refs[:limit] if limit else refs


def _finding_evidence_table(db: CaseDB, refs: list[str], limit: int = 8) -> str:
    """Resolve refs to short factual descriptions (deterministic appendix)."""
    rows: list[str] = []
    for ref in refs[:limit]:
        kind, _, ident = str(ref).partition(":")
        if not ident.isdigit():
            continue
        rid = int(ident)
        desc = ""
        if kind == "evtx":
            r = db.conn.execute("SELECT timestamp, channel, event_id, summary FROM evtx_records WHERE id = ?", (rid,)).fetchone()
            if r:
                desc = f"{r['timestamp'] or '?'} [{r['channel']}] {truncate(r['summary'], 220)}"
        elif kind == "process":
            r = db.conn.execute("SELECT pid, ppid, name, cmdline FROM memory_processes WHERE id = ?", (rid,)).fetchone()
            if r:
                desc = f"PID {r['pid']} (PPID {r['ppid']}) {r['name']}: {truncate(r['cmdline'] or '', 200)}"
        elif kind == "conn":
            r = db.conn.execute("SELECT pid, process, proto, local_addr, local_port, remote_addr, remote_port, state FROM memory_connections WHERE id = ?", (rid,)).fetchone()
            if r:
                desc = f"{r['process']} (PID {r['pid']}) {r['proto']} {r['local_addr']}:{r['local_port']} -> {r['remote_addr']}:{r['remote_port']} {r['state'] or ''}"
        elif kind == "malfind":
            r = db.conn.execute("SELECT pid, process, protection, start_vpn, end_vpn FROM memory_malfind WHERE id = ?", (rid,)).fetchone()
            if r:
                desc = f"{r['process']} (PID {r['pid']}) {r['start_vpn']}-{r['end_vpn']} {r['protection']}"
        elif kind == "service":
            r = db.conn.execute("SELECT name, binary, state FROM memory_services WHERE id = ?", (rid,)).fetchone()
            if r:
                desc = f"Service {r['name']} [{r['state']}] -> {truncate(r['binary'], 180)}"
        elif kind == "strhit":
            r = db.conn.execute("SELECT pattern_id, offset, text FROM memory_string_hits WHERE id = ?", (rid,)).fetchone()
            if r:
                desc = f"Memory string ({r['pattern_id']} @ offset {r['offset']}): {truncate(r['text'], 220)}"
        elif kind == "disk":
            r = db.conn.execute("SELECT path, category, size, deleted, extracted_path, flags_json FROM disk_files WHERE id = ?", (rid,)).fetchone()
            if r:
                desc = f"Disk file [{r['category']}] {r['path']} ({r['size']} bytes){' (deleted)' if r['deleted'] else ''}"
        elif kind == "reg":
            r = db.conn.execute("SELECT hive, category, key_path, value_name, value_data FROM registry_entries WHERE id = ?", (rid,)).fetchone()
            if r:
                desc = f"Registry [{r['category']}] {r['key_path']} :: {r['value_name']} = {truncate(r['value_data'], 180)}"
        elif kind == "ioc":
            r = db.conn.execute("SELECT type, value, occurrence_count FROM iocs WHERE id = ?", (rid,)).fetchone()
            if r:
                desc = f"IOC {r['type']}={r['value']} (occurrences: {r['occurrence_count']})"
        elif kind == "evidence":
            r = db.conn.execute("SELECT kind, path, sha256, status FROM evidence WHERE id = ?", (rid,)).fetchone()
            if r:
                desc = f"Evidence #{rid} {r['kind']} {Path(r['path']).name} sha256={r['sha256'][:24]}… status={r['status']}"
        elif kind == "tool":
            r = db.conn.execute("SELECT tool, plugin, status, summary, error FROM tool_runs WHERE id = ?", (rid,)).fetchone()
            if r:
                desc = f"Tool run {r['tool']}/{r['plugin'] or '-'} [{r['status']}] {truncate(r['error'] or r['summary'] or '', 200)}"
        if desc:
            rows.append(f"| `{ref}` | {_md_escape(desc)} |")
    if not rows:
        return ""
    return "| Ref | Resolved evidence |\n|---|---|\n" + "\n".join(rows)


def _findings_detailed_md(db: CaseDB, findings: list[dict[str, Any]], include_evidence: bool = True) -> str:
    if not findings:
        return "_No findings in this category._\n"
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out: list[str] = []
    for f in sorted(findings, key=lambda x: (order.get(x["severity"], 9), x["id"])):
        mitre = ", ".join(f"{m} ({MITRE_NAMES.get(m, m)})" for m in (f.get("mitre_json") or [])) or "—"
        out.append(f"### [F-{f['id']}] {f['title']}")
        out.append(
            f"**Severity:** {f['severity'].upper()} · **Confidence:** {f['confidence']} · **Status:** {f['status']} · "
            f"**Category:** {f.get('category') or '—'} · **Source:** {f.get('source')} · **ATT&CK:** {mitre}"
        )
        out.append("")
        out.append(str(f.get("description") or "").strip())
        rec = f.get("recommendation")
        if rec:
            out.append("")
            out.append(f"**Recommendation:** {rec}")
        refs = _refs(f)
        out.append("")
        out.append("**Evidence refs:** " + ", ".join(f"`{r}`" for r in refs))
        if include_evidence:
            table = _finding_evidence_table(db, refs)
            if table:
                out.append("")
                out.append(table)
        if f.get("close_reason"):
            out.append("")
            out.append(f"**Close reason:** {f['close_reason']}")
        out.append("")
    return "\n".join(out)


def _evidence_table_md(db: CaseDB) -> str:
    lines = ["| ID | File | Kind / Subtype | Size | SHA-256 | Status | Notes |", "|---|---|---|---|---|---|---|"]
    for ev in db.list_evidence():
        meta = ev.get("metadata") or {}
        stats = meta.get("stats") if isinstance(meta, dict) else {}
        notes = []
        if ev.get("error"):
            notes.append(truncate(ev["error"], 140))
        if isinstance(meta, dict) and meta.get("warnings"):
            notes.append(truncate("; ".join(map(str, meta["warnings"])), 160))
        if isinstance(stats, dict) and stats.get("os_family"):
            notes.append(f"OS={stats['os_family']}")
        lines.append(
            f"| {ev['id']} | {_md_escape(Path(ev['path']).name)} | {ev['kind']} / {ev.get('subtype') or '—'} | {human_size(ev['size'])} | `{ev['sha256']}` | {ev['status']} | {_md_escape('; '.join(notes)) or '—'} |"
        )
    return "\n".join(lines)


def _timeline_rows_for_report(db: CaseDB, limit: int = 50) -> list[Any]:
    # High-signal event IDs plus non-EVTX timeline entries; fall back to EVTX timeline for tiny cases.
    signal_ids = (104, 1100, 1102, 1116, 1117, 4720, 4722, 4726, 4728, 4732, 4756, 7045, 4698, 4702)
    rows = db.conn.execute(
        f"""
        SELECT ts, source, kind, summary, ref_table, ref_id, evidence_id, id
        FROM timeline
        WHERE source IN ('memory','disk','registry') OR (source = 'evtx' AND kind != 'event')
           OR (source = 'evtx' AND ref_id IN (SELECT id FROM evtx_records WHERE event_id IN ({','.join('?' for _ in signal_ids)})))
        ORDER BY ts ASC, id ASC LIMIT ?
        """,
        tuple(signal_ids) + (limit,),
    ).fetchall()
    if not rows and db.table_count("timeline"):
        rows = db.conn.execute("SELECT ts, source, kind, summary, ref_table, ref_id, evidence_id, id FROM timeline ORDER BY ts ASC, id ASC LIMIT ?", (limit,)).fetchall()
    return rows


def _auto_narrative_md(db: CaseDB) -> str:
    rows = _timeline_rows_for_report(db, 45)
    if not rows:
        return "_No timeline entries were recovered._\n"
    out = ["Selected chronological events (UTC; +00:00 display omitted). The full timeline is in `timeline.csv`.\n"]
    for r in rows:
        ref = f" ({r['ref_table']}:{r['ref_id']})" if r["ref_table"] and r["ref_id"] else ""
        out.append(f"- **{r['ts'] or 'time unknown'}** [{r['source']}/{r['kind']}]{ref} — {truncate(r['summary'], 320)}")
    return "\n".join(out) + "\n"


def _mitre_table_md(findings: list[dict[str, Any]]) -> str:
    by_tech: dict[str, list[str]] = defaultdict(list)
    for f in findings:
        for m in f.get("mitre_json") or []:
            by_tech[m].append(f"F-{f['id']}")
    if not by_tech:
        return "_No ATT&CK techniques mapped._\n"
    lines = ["| Technique | Name | Findings |", "|---|---|---|"]
    for tech in sorted(by_tech):
        lines.append(f"| {tech} | {MITRE_NAMES.get(tech, '—')} | {', '.join(dict.fromkeys(by_tech[tech]))} |")
    return "\n".join(lines)


def _recommendations_md(findings: list[dict[str, Any]]) -> str:
    recs: list[str] = []
    for f in sorted(findings, key=lambda x: (SEVERITY_ORDER.get(x["severity"], 9), x["id"])):
        if f.get("recommendation"):
            recs.append(f"- **From F-{f['id']} ({f['severity']}):** {f['recommendation']}")
    generic = [
        "- **Preserve evidence:** keep original images read-only, store SHA-256 hashes and this case directory according to your evidence-handling policy.",
        "- **Validate before containment:** every automated/AI-derived conclusion should be confirmed by an analyst against the cited evidence before destructive or externally visible actions.",
    ]
    return "\n".join(generic + recs) + "\n"


def _gaps_md(db: CaseDB, cfg: Config | None, agent_result: dict[str, Any] | None) -> str:
    lines: list[str] = []
    evidence = db.list_evidence()
    for ev in evidence:
        meta = ev.get("metadata") or {}
        stats = meta.get("stats") if isinstance(meta, dict) else {}
        if ev["status"] in {"failed", "completed_with_warnings"}:
            lines.append(f"- Evidence #{ev['id']} ({Path(ev['path']).name}) status **{ev['status']}**: {ev.get('error') or 'warning(s) recorded'}")
        if isinstance(stats, dict):
            scan = stats.get("string_scan") or {}
            if scan.get("timed_out"):
                lines.append(f"- Evidence #{ev['id']}: memory strings scan timed out; IOC/string coverage is partial.")
            for warn in (meta.get("warnings") or [])[:5] if isinstance(meta, dict) else []:
                lines.append(f"- Evidence #{ev['id']}: {truncate(warn, 240)}")
            if stats.get("truncated"):
                lines.append(f"- Evidence #{ev['id']}: disk listing was truncated at the configured file limit; some files/metadata were not enumerated.")
    issues = db.conn.execute("SELECT tool, plugin, status, error FROM tool_runs WHERE status IN ('error','timeout','skipped') ORDER BY id DESC LIMIT 12").fetchall()
    for r in issues:
        lines.append(f"- Parser/tool issue: `{r['tool']}/{r['plugin'] or '-'}` → **{r['status']}** {truncate(r['error'] or '', 180)}")
    lines += [
        "- Network/host telemetry outside the provided images (proxy, DNS, firewall, EDR, domain controller logs) was not available; conclusions are limited to the acquired evidence.",
        "- Deterministic heuristics (encoded PowerShell, LOLBins, malfind, service paths, etc.) can produce false positives; severity/confidence reflect this uncertainty and should be validated by an analyst.",
        "- Memory parsing depends on Volatility 3 symbol availability; without matching symbols, process/network/injection coverage is reduced to string-based indicators.",
        "- Disk parsing extracts only targeted high-value files (registry hives, EVTX, web/persistence/script artifacts) within configured size budgets; unextracted files remain listed in the database metadata.",
    ]
    if cfg is not None:
        lines.append(f"- Analysis configuration: Volatility profile `{cfg.vol_profile}`, max disk files `{cfg.max_disk_files}`, extraction budget `{human_size(cfg.max_extract_bytes)}`.")
    if agent_result is not None:
        if not agent_result.get("ran"):
            lines.append(f"- AI analysis: **not performed** ({truncate(agent_result.get('error') or 'disabled', 220)}). This report was generated deterministically from the findings register.")
        elif agent_result.get("error"):
            lines.append(f"- AI analysis: partial/failed ({truncate(agent_result.get('error'), 220)}). Findings added by the model before failure (if any) are included.")
        else:
            lines.append("- AI analysis: the narrative was produced by an LLM (DeepSeek V4.1 Flash) from tool outputs. Treat its narrative as analyst work product that must be reviewed; validated findings, IOCs and evidence tables in the appendices are generated deterministically from the case database.")
    return "\n".join(lines) + "\n"


def _auto_executive_summary(db: CaseDB, findings: list[dict[str, Any]], mode: str) -> str:
    case = db.get_case()
    counts = db.counts_summary()
    active = [f for f in findings if f["status"] != "dismissed"]
    by_sev = Counter(f["severity"] for f in active)
    ev_txt = ", ".join(f"{e['kind']} ({e['status']})" for e in db.list_evidence()) or "no evidence"
    summary = [
        f"Case **{case.get('name', 'untitled')}** contains {counts['evidence']} evidence item(s): {ev_txt}. "
        f"Parsing produced {counts['evtx_records']} event log record(s), {counts['memory_processes']} memory process(es), "
        f"{counts['memory_connections']} memory connection(s), {counts['memory_malfind']} malfind hit(s), "
        f"{counts['disk_files']} filesystem entry/entries, {counts['registry_entries']} targeted registry value(s) and "
        f"{counts['iocs']} indicator(s)."
    ]
    if active:
        sev_str = ", ".join(f"{k}: {by_sev[k]}" for k in ("critical", "high", "medium", "low", "info") if by_sev.get(k))
        top = sorted(active, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["id"]))[:4]
        summary.append(
            f"The findings register holds **{len(active)} active finding(s)** ({sev_str}); "
            f"{len([f for f in findings if f['status'] == 'dismissed'])} finding(s) were dismissed. "
            "Top items: " + "; ".join(f"**F-{f['id']}** {f['title']} [{f['severity']}/{f['confidence']}]" for f in top) + "."
        )
    else:
        summary.append("No active findings were generated from the available evidence. This does not prove the absence of compromise; review the coverage gaps below.")
    if mode == "deterministic":
        summary.append(
            "This report was produced in deterministic mode (no LLM narrative). Findings are rule-based leads backed by cited evidence rows; "
            "each should be reviewed by an analyst."
        )
    else:
        summary.append("The narrative below was generated by the AI analyst; appendices provide the deterministic, evidence-validated register.")
    return "\n\n".join(summary) + "\n"


def _deterministic_report(db: CaseDB, cfg: Config | None, agent_result: dict[str, Any] | None) -> str:
    case = db.get_case()
    findings = db.list_findings()
    active = [f for f in findings if f["status"] != "dismissed"]
    dismissed = [f for f in findings if f["status"] == "dismissed"]
    out: list[str] = [f"# DFIR Investigation Report — {case.get('name', 'untitled')}", ""]
    out += ["## Executive Summary", _auto_executive_summary(db, findings, "deterministic")]
    out += ["## Scope, Evidence & Reliability", _evidence_table_md(db), ""]
    out += ["## Attack Narrative & Timeline", _auto_narrative_md(db)]
    out += ["## Key Findings", _findings_detailed_md(db, active, include_evidence=True)]
    if dismissed:
        out += ["### Dismissed findings (audit trail)", "\n".join(f"- **F-{f['id']}** {f['title']} — {f.get('close_reason') or 'no reason recorded'}" for f in dismissed) + "\n"]
    out += ["## MITRE ATT&CK Mapping", _mitre_table_md(active), ""]
    out += ["## Recommendations", _recommendations_md(active)]
    out += ["## Evidence Gaps & Limitations", _gaps_md(db, cfg, agent_result)]
    body = "\n".join(out).rstrip() + "\n"
    # Keep report structure consistent with LLM-generated reports: append validated register, IOCs,
    # coverage diagnostics and methodology. Body sections above remain the deterministic narrative.
    return body + "\n" + _appendices_md(db, cfg, agent_result)


def _ioc_rows(db: CaseDB, limit: int = 60) -> list[dict[str, Any]]:
    rows = db.conn.execute(
        "SELECT id, type, value, normalized, is_public, is_common, occurrence_count, first_seen, last_seen FROM iocs WHERE is_common = 0 AND is_public = 1 ORDER BY occurrence_count DESC, id LIMIT ?",
        (limit,),
    ).fetchall()
    out = []
    for r in rows:
        src = db.conn.execute("SELECT DISTINCT source FROM ioc_occurrences WHERE ioc_id = ? ORDER BY source LIMIT 6", (r["id"],)).fetchall()
        out.append({**dict(r), "sources": [s["source"] for s in src]})
    return out


def _ioc_appendix_md(db: CaseDB) -> str:
    rows = _ioc_rows(db, 60)
    total_public = db.conn.execute("SELECT COUNT(*) FROM iocs WHERE is_common = 0 AND is_public = 1").fetchone()[0]
    if not rows:
        return "_No public non-common indicators were extracted._\n"
    lines = [f"Top {len(rows)} of {total_public} public indicators (full list in `iocs.json`):", "", "| Ref | Type | Value | Occurrences | First seen (UTC) | Last seen (UTC) | Sources |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| ioc:{r['id']} | {r['type']} | `{_md_escape(r['value'])}` | {r['occurrence_count']} | {r['first_seen'] or '—'} | {r['last_seen'] or '—'} | {_md_escape(', '.join(r['sources']))} |")
    lines.append("")
    lines.append("Private/local IPs, common vendor domains and raw file paths are retained in the database but excluded from this table to reduce noise.")
    return "\n".join(lines) + "\n"


def _appendices_md(db: CaseDB, cfg: Config | None, agent_result: dict[str, Any] | None) -> str:
    findings = db.list_findings()
    active = [f for f in findings if f["status"] != "dismissed"]
    dismissed = [f for f in findings if f["status"] == "dismissed"]
    out: list[str] = ["", "---", "", "# Appendix A — Validated Findings Register", "",
                      "All findings below were generated or updated through the evidence-reference gate. Open/confirmed findings require analyst review before action.", ""]
    out.append(_findings_detailed_md(db, active, include_evidence=True))
    if dismissed:
        out.append("### Dismissed findings (audit trail)\n")
        for f in dismissed:
            out.append(f"- **F-{f['id']}** {f['title']} — {f.get('close_reason') or 'no reason recorded'}")
        out.append("")
    out += ["# Appendix B — Indicators of Compromise", _ioc_appendix_md(db)]
    out += ["# Appendix C — Evidence, Coverage & Parser Diagnostics", _evidence_table_md(db), ""]
    issues = db.conn.execute("SELECT id, evidence_id, tool, plugin, status, error, summary, duration_ms, row_count FROM tool_runs WHERE status NOT IN ('ok') ORDER BY id").fetchall()
    if issues:
        out += ["Non-OK parser/tool runs:", "", "| Ref | Evidence | Tool / plugin | Status | Detail |", "|---|---|---|---|---|"]
        for r in issues[:40]:
            out.append(f"| tool:{r['id']} | {r['evidence_id'] if r['evidence_id'] is not None else '—'} | {r['tool']} / {r['plugin'] or '—'} | {r['status']} | {_md_escape(truncate(r['error'] or r['summary'] or '', 240))} |")
        out.append("")
    all_runs = db.conn.execute("SELECT COUNT(*) FROM tool_runs").fetchone()[0]
    out.append(f"Tool runs recorded: {all_runs} (see `case_manifest.json` / database `tool_runs` for full audit trail).")
    out.append("")
    out += ["# Appendix D — Methodology & Limitations", _gaps_md(db, cfg, agent_result)]
    out.append(
        "Method: original evidence files were hashed with SHA-256 and accessed read-only. EVTX records were parsed with python-evtx; "
        "memory images were analysed with Volatility 3 (auto-detected OS, profile-based plugins) plus a GNU strings IOC scan; disk images "
        "(.E01/.dd) were parsed with The Sleuth Kit (mmls/fsstat/fls/icat), with E01 decompression via pyewf when needed, targeted extraction, "
        "regipy hive parsing and recursive EVTX parsing of extracted logs. Deterministic rules then generated evidence-cited findings, and "
        "an LLM analyst (when enabled) validated/extended them through gated tools. No tool can modify evidence; all derived files live in this case directory."
    )
    out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# exports
# ---------------------------------------------------------------------------
def _write_findings_json(db: CaseDB, path: Path) -> None:
    rows = []
    for f in db.list_findings():
        rows.append({
            "ref": f"F-{f['id']}", "id": f["id"], "title": f["title"], "severity": f["severity"], "confidence": f["confidence"],
            "status": f["status"], "category": f.get("category"), "source": f.get("source"), "rule_id": f.get("rule_id"),
            "description": f["description"], "recommendation": f.get("recommendation"), "evidence_refs": f.get("evidence_refs_json") or [],
            "mitre": f.get("mitre_json") or [], "close_reason": f.get("close_reason"), "created_at": f.get("created_at"), "updated_at": f.get("updated_at"),
        })
    write_json(path, {"case": db.get_case().get("name"), "exported_at": utc_now(), "findings": rows})


def _write_iocs_json(db: CaseDB, path: Path) -> None:
    out = []
    for r in db.conn.execute("SELECT * FROM iocs ORDER BY is_public DESC, is_common ASC, occurrence_count DESC, id").fetchall():
        occ = db.conn.execute("SELECT evidence_id, source, ref_table, ref_id, context, seen_at FROM ioc_occurrences WHERE ioc_id = ? ORDER BY seen_at LIMIT 8", (r["id"],)).fetchall()
        out.append({
            "ref": f"ioc:{r['id']}", "type": r["type"], "value": r["value"], "normalized": r["normalized"],
            "is_public": bool(r["is_public"]), "is_common": bool(r["is_common"]), "occurrence_count": r["occurrence_count"],
            "first_seen": r["first_seen"], "last_seen": r["last_seen"], "samples": [dict(o) for o in occ],
        })
    write_json(path, {"case": db.get_case().get("name"), "exported_at": utc_now(), "count": len(out), "iocs": out})


def _write_timeline_csv(db: CaseDB, path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["timestamp", "source", "kind", "summary", "entity", "ref", "evidence_id"])
        for r in db.conn.execute("SELECT * FROM timeline ORDER BY ts ASC, id ASC"):
            ref = f"{r['ref_table']}:{r['ref_id']}" if r["ref_table"] and r["ref_id"] else ""
            w.writerow([r["ts"] or "", r["source"], r["kind"], r["summary"] or "", r["entity"] or "", ref, r["evidence_id"] if r["evidence_id"] is not None else ""])


def write_case_exports(db: CaseDB, paths: dict[str, Path], cfg: Config, agent_result: dict[str, Any] | None = None) -> dict[str, Path]:
    root = paths["root"]
    files = {
        "findings": root / "findings.json",
        "iocs": root / "iocs.json",
        "timeline": root / "timeline.csv",
        "manifest": root / "case_manifest.json",
    }
    _write_findings_json(db, files["findings"])
    _write_iocs_json(db, files["iocs"])
    _write_timeline_csv(db, files["timeline"])
    agent_summary = None
    if agent_result is not None:
        agent_summary = {
            "ran": agent_result.get("ran"),
            "error": agent_result.get("error"),
            "model": agent_result.get("model"),
            "base_url": agent_result.get("base_url"),
            "steps": agent_result.get("steps"),
            "finish_reason": agent_result.get("finish_reason"),
            "usage": agent_result.get("usage"),
            "duration_ms": agent_result.get("duration_ms"),
            "missing_sections": agent_result.get("missing_sections"),
            "has_narrative": bool(agent_result.get("final_report")),
        }
    outputs = {}
    for name in ("report.md", "agent_report.md", "findings.json", "iocs.json", "timeline.csv"):
        p = root / name
        if p.exists():
            outputs[name] = {"bytes": p.stat().st_size, "sha256": sha256_file(p)}
    evidence_manifest = []
    for ev in db.list_evidence():
        meta = ev.get("metadata") or {}
        stats = meta.get("stats") if isinstance(meta, dict) else {}
        evidence_manifest.append({
            "id": ev["id"], "ref": f"evidence:{ev['id']}", "path": ev["path"], "original_name": meta.get("original_name") if isinstance(meta, dict) else None,
            "kind": ev["kind"], "subtype": ev.get("subtype"), "size_bytes": ev["size"], "sha256": ev["sha256"],
            "status": ev["status"], "error": ev.get("error"), "acquired_at": ev.get("created_at"), "parsed_at": ev.get("completed_at"),
            "metadata": {k: v for k, v in meta.items() if k not in {"stats"}} if isinstance(meta, dict) else {},
            "stats_summary": {k: stats.get(k) for k in ("parsed", "errors", "os_family", "processes", "connections", "malfind", "services", "string_hits", "filesystems", "files", "extracted", "registry_entries", "evtx_records", "provider", "profile") if isinstance(stats, dict) and stats.get(k) is not None},
        })
    manifest = {
        "case": {"name": db.get_case().get("name"), "created_at": db.get_case().get("created_at"), "status": db.get_case().get("status")},
        "generated_at": utc_now(),
        "dfir_agent_version": __version__,
        "notes": "Original evidence files are read-only and were never modified. All derived outputs live in this case directory. Verify hashes before and after transport.",
        "evidence": evidence_manifest,
        "counts": db.counts_summary(),
        "config": cfg.redacted() if cfg is not None else None,
        "agent": agent_summary,
        "outputs": outputs,
        "transcript": "logs/agent_transcript.json" if (root / "logs" / "agent_transcript.json").exists() else None,
    }
    write_json(files["manifest"], manifest)
    return files


def assemble_and_write_report(
    db: CaseDB,
    paths: dict[str, Path],
    cfg: Config | None = None,
    agent_result: dict[str, Any] | None = None,
) -> dict[str, Path]:
    """Compose report.md from the optional AI narrative + deterministic appendices."""
    root = paths["root"]
    case = db.get_case()
    narrative = None
    if agent_result is not None:
        # An explicit agent_result without a final_report means "no AI narrative for this assembly"
        # (e.g. --no-llm or `report --deterministic`) — do not silently resurrect a saved narrative.
        if agent_result.get("final_report"):
            narrative = str(agent_result["final_report"]).strip()
    elif case.get("agent_report"):
        narrative = str(case["agent_report"]).strip()
    agent_summary = agent_result if agent_result is not None else ({"ran": True} if narrative else {"ran": False, "error": "not run"})
    if narrative:
        lines = narrative.splitlines()
        if not lines or not lines[0].lstrip().startswith("# "):
            narrative = f"# DFIR Investigation Report — {case.get('name', 'untitled')}\n\n" + narrative
        missing = (agent_result or {}).get("missing_sections") or []
        extra = ""
        if missing:
            builder = {
                "Scope, Evidence & Reliability": lambda: "## Scope, Evidence & Reliability (generated)\n" + _evidence_table_md(db) + "\n",
                "Key Findings": lambda: "## Key Findings (generated)\n" + _findings_detailed_md(db, [f for f in db.list_findings() if f["status"] != "dismissed"], include_evidence=False),
                "MITRE ATT&CK Mapping": lambda: "## MITRE ATT&CK Mapping (generated)\n" + _mitre_table_md([f for f in db.list_findings() if f["status"] != "dismissed"]) + "\n",
                "Recommendations": lambda: "## Recommendations (generated)\n" + _recommendations_md([f for f in db.list_findings() if f["status"] != "dismissed"]),
                "Evidence Gaps & Limitations": lambda: "## Evidence Gaps & Limitations (generated)\n" + _gaps_md(db, cfg, agent_summary),
                "Executive Summary": lambda: "## Executive Summary (generated)\n" + _auto_executive_summary(db, db.list_findings(), "deterministic"),
                "Attack Narrative & Timeline": lambda: "## Attack Narrative & Timeline (generated)\n" + _auto_narrative_md(db),
            }
            for label in missing:
                fn = builder.get(label)
                if fn:
                    extra += "\n\n" + fn()
        report = narrative.rstrip() + extra + "\n" + _appendices_md(db, cfg, agent_summary)
    else:
        report = _deterministic_report(db, cfg, agent_summary)
    report_path = root / "report.md"
    report_path.write_text(report.rstrip() + "\n", encoding="utf-8")
    return {"report": report_path, "findings": root / "findings.json", "iocs": root / "iocs.json", "timeline": root / "timeline.csv", "manifest": root / "case_manifest.json"}
