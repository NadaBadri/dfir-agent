"""Deterministic DFIR detection rules.

Every rule works only from rows already persisted by the parsers and emits
findings that cite the exact evidence rows (``evtx:12``, ``process:3`` ...).
The LLM analyst can later confirm, dismiss, enrich or add findings, but every
reference is validated against the database (see CaseDB.validate_refs).
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from .event_semantics import (
    EVENT_NAMES,
    extract_commandline,
    extract_ip,
    extract_process_name,
    extract_user,
    event_name,
)
from .ioc import is_private_or_local_ip
from .suspicious import PATTERN_BY_ID, SuspiciousPattern, match_patterns
from ..db import CaseDB
from ..utils import json_loads, truncate, utc_now

SUSPICIOUS_PORTS = {4444, 4445, 5555, 6667, 8888, 9001, 9050, 1080, 1337, 31337, 12345, 5432, 6379, 27017, 445, 135, 139, 5985, 5986, 23, 21}
LOLBIN_PROCESSES = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "curl.exe", "wget", "nc.exe", "ncat.exe",
    "psexec.exe", "psexec64.exe", "installutil.exe", "msbuild.exe", "forfiles.exe", "python.exe", "python3",
    "robocopy.exe", "xcopy.exe", "ftp.exe", "tftp.exe", "reg.exe", "sc.exe", "schtasks.exe",
}
DEFENDER_THREAT_SEVERITY = {"severe": "critical", "high": "high", "medium": "medium", "low": "low"}


# ---------------------------------------------------------------------------
# common helpers
# ---------------------------------------------------------------------------
def _data(row: Any) -> dict[str, Any]:
    raw = row["data_json"] if "data_json" in row.keys() else None
    data = json_loads(raw, default={})
    return data if isinstance(data, dict) else {}


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _iso(dt: datetime | None) -> str:
    if dt is None:
        return ""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _is_public_ip(value: str | None) -> bool:
    if not value:
        return False
    val = value.strip().strip("[]")
    try:
        ip = ipaddress.ip_address(val.split("%")[0])
    except ValueError:
        return False
    return bool(ip.is_global)


def _unique(seq: Iterable[Any]) -> list[Any]:
    return list(dict.fromkeys(seq))


def _refs_limited(refs: list[str], limit: int = 25) -> list[str]:
    return _unique(refs)[:limit]


def _short_cmd(text: str, limit: int = 300) -> str:
    return truncate(" ".join(str(text).split()), limit)


# ---------------------------------------------------------------------------
# EVTX rules
# ---------------------------------------------------------------------------
def rule_audit_log_cleared(db: CaseDB) -> int:
    rows = db.conn.execute(
        "SELECT * FROM evtx_records WHERE event_id IN (1102, 104) ORDER BY timestamp"
    ).fetchall()
    if not rows:
        return 0
    refs = [f"evtx:{r['id']}" for r in rows[:25]]
    lines = []
    for r in rows[:10]:
        lines.append(f"- {r['timestamp'] or 'unknown time'} [{r['channel']}] {r['summary']}")
    fid = db.upsert_rule_finding(
        rule_id="evtx_audit_log_cleared",
        entity_key="audit_log_cleared",
        title="Security audit log was cleared",
        description=(
            f"{len(rows)} audit log clearing event(s) (1102/104) were recorded. Attackers commonly clear logs to "
            "destroy evidence after compromise.\n\n" + "\n".join(lines)
        ),
        severity="high",
        confidence="high",
        category="defense_evasion",
        evidence_refs=refs,
        mitre=["T1070.001"],
        recommendation=(
            "Preserve the EVTX files and central log copies immediately, identify the account/host that cleared the log, "
            "check for gaps in event record IDs and correlate with other artifacts (memory/disk) for activity before the clear."
        ),
    )
    db.conn.commit()
    return 1 if fid else 0


def rule_external_logons(db: CaseDB) -> int:
    rows = db.conn.execute("SELECT * FROM evtx_records WHERE event_id = 4624 ORDER BY timestamp").fetchall()
    if not rows:
        return 0
    priv_rows: dict[str, list[Any]] = defaultdict(list)
    for r in db.conn.execute("SELECT id, timestamp, summary, data_json FROM evtx_records WHERE event_id = 4672").fetchall():
        lid = str(_data(r).get("SubjectLogonId") or "").lower()
        if lid and lid not in {"0x0", "0x0000000000000000", "-"}:
            priv_rows[lid].append(r)

    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        d = _data(r)
        ip = str(d.get("IpAddress") or "").strip()
        if not _is_public_ip(ip):
            continue
        ltype = str(d.get("LogonType") or "").strip()
        user = str(d.get("TargetUserName") or "?").strip()
        if ltype not in {"3", "8", "9", "10", "11", "12"}:
            continue
        groups[(user.lower(), ip, ltype)].append(
            {"id": int(r["id"]), "timestamp": r["timestamp"], "summary": r["summary"], "user": user, "ip": ip, "type": ltype, "logon_id": str(d.get("TargetLogonId") or "").lower(), "workstation": d.get("WorkstationName") or ""}
        )

    created = 0
    # Cap groups to avoid flooding on huge datasets, prioritising RDP and unusual users.
    ordered = sorted(groups.items(), key=lambda kv: (0 if kv[0][2] == "10" else 1, -len(kv[1])))
    for (user_l, ip, ltype), events in ordered[:40]:
        events.sort(key=lambda e: e["timestamp"] or "")
        first, last = events[0], events[-1]
        priv_refs: list[str] = []
        priv_times: list[str] = []
        for ev in events:
            if ev["logon_id"] in priv_rows:
                for pr in priv_rows[ev["logon_id"]][:3]:
                    priv_refs.append(f"evtx:{pr['id']}")
                    priv_times.append(pr["timestamp"] or "")
        refs = [f"evtx:{e['id']}" for e in events[:20]] + priv_refs
        type_label = {"10": "RemoteInteractive (RDP)", "3": "Network", "8": "NetworkCleartext", "9": "NewCredentials", "11": "CachedInteractive", "12": "CachedRemoteInteractive"}.get(ltype, ltype)
        is_rdp = ltype == "10"
        title = f"External {'RDP' if is_rdp else 'network'} logon: {first['user']} from {ip}"
        severity = "high" if is_rdp else "medium"
        if priv_refs and not is_rdp:
            severity = "high"
        desc = (
            f"Account **{first['user']}** successfully logged on via logon type {ltype} ({type_label}) from public IP **{ip}** "
            f"{len(events)} time(s) between {first['timestamp']} and {last['timestamp']}.\n\n"
            f"- Workstation: {first['workstation'] or '-'}\n"
            f"- Sample: {first['summary']}\n"
        )
        if priv_refs:
            desc += f"- **{len(priv_refs)} special-privilege assignment event(s) (4672) matched this logon ID** ({', '.join(t for t in _unique(priv_times) if t)[:200]})\n"
        desc += (
            "\nA successful logon from a public IP is not proof of compromise (VPN, remote work or cloud NAT are possible). "
            "Validate the IP against organizational egress/VPN ranges and review activity in the session."
        )
        db.upsert_rule_finding(
            rule_id="evtx_external_logon",
            entity_key=f"{user_l}|{ip}|{ltype}",
            title=title,
            description=desc,
            severity=severity,
            confidence="medium",
            category="initial_access",
            evidence_refs=_refs_limited(refs),
            mitre=["T1078", "T1021.001" if is_rdp else "T1021"],
            recommendation=(
                "Verify with the user and identity team whether this logon was authorised; geolocate the source IP, inspect "
                "the logon session's subsequent process/network activity and reset credentials if suspicious."
            ),
        )
        created += 1
    db.conn.commit()
    return created


def rule_brute_force(db: CaseDB) -> int:
    rows = db.conn.execute("SELECT * FROM evtx_records WHERE event_id = 4625 ORDER BY timestamp").fetchall()
    created = 0
    if rows:
        parsed = []
        for r in rows:
            d = _data(r)
            parsed.append(
                {
                    "id": int(r["id"]),
                    "dt": _parse_dt(r["timestamp"]),
                    "ts": r["timestamp"],
                    "user": str(d.get("TargetUserName") or "").strip(),
                    "ip": str(d.get("IpAddress") or "-").strip() or "-",
                    "workstation": str(d.get("WorkstationName") or "").strip(),
                    "summary": r["summary"],
                }
            )
        # 1) Per user+source brute force (>=5 failures in 10 minutes)
        by_user: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for e in parsed:
            if e["dt"] is None or not e["user"] or e["user"] == "-":
                continue
            by_user[(e["user"].lower(), e["ip"])].append(e)
        window = timedelta(minutes=10)
        for (user_l, ip), evs in sorted(by_user.items(), key=lambda kv: -len(kv[1]))[:60]:
            evs.sort(key=lambda x: x["dt"])
            best: list[dict[str, Any]] = []
            left = 0
            for right in range(len(evs)):
                while evs[right]["dt"] - evs[left]["dt"] > window:
                    left += 1
                if right - left + 1 > len(best):
                    best = evs[left : right + 1]
            if len(best) < 5:
                continue
            start_dt, end_dt = best[0]["dt"], best[-1]["dt"]
            successes = [
                r
                for r in db.conn.execute("SELECT id, timestamp, summary, data_json FROM evtx_records WHERE event_id = 4624 AND timestamp >= ? AND timestamp <= ?", (best[0]["ts"], (end_dt + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.000000Z"))).fetchall()
                if str(_data(r).get("IpAddress") or "").strip() == best[0]["ip"] and str(_data(r).get("TargetUserName") or "").lower() == user_l
            ]
            refs = [f"evtx:{e['id']}" for e in best[:20]] + [f"evtx:{s['id']}" for s in successes[:5]]
            sev = "high" if len(best) >= 10 or successes else "medium"
            conf = "high" if len(best) >= 10 or successes else "medium"
            user_display = best[0]["user"]
            desc = (
                f"{len(best)} failed logon attempts (4625) for account **{user_display}** from **{ip or '-'}** within a 10-minute window "
                f"({best[0]['ts']} – {best[-1]['ts']}).\n\n"
                f"- Peak failure count: {len(best)}\n"
                f"- Distinct workstations claiming this name: {', '.join(sorted({e['workstation'] for e in best if e['workstation']})) or '-'}\n"
            )
            if successes:
                desc += f"- **A successful logon (4624) from the same account/IP followed** ({len(successes)} event(s)): {successes[0]['summary']}\n"
                desc += "\nThis pattern is consistent with a successful password guessing/spraying attack. Treat the account as potentially compromised."
            else:
                desc += "\nNo matching successful logon was observed in the following hour, but the account may still be at risk (including lockout/DoS or attempts against other services)."
            db.upsert_rule_finding(
                rule_id="evtx_brute_force",
                entity_key=f"{user_l}|{best[0]['ip']}",
                title=f"Suspected brute force against '{user_display}' from {best[0]['ip']}",
                description=desc,
                severity=sev,
                confidence=conf,
                category="credential_access",
                evidence_refs=_refs_limited(refs),
                mitre=["T1110", "T1110.001"],
                recommendation=(
                    "Check whether the source IP is trusted, review account lockout/authentication logs on other systems, "
                    "enforce MFA and reset the account password if any success followed the failures."
                ),
            )
            created += 1

        # 2) Password spraying: one source IP failing against many users in 15 minutes
        by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for e in parsed:
            if e["dt"] is not None and e["ip"] not in {"", "-"} and e["user"] not in {"", "-"}:
                by_ip[e["ip"]].append(e)
        spray_window = timedelta(minutes=15)
        for ip, evs in sorted(by_ip.items(), key=lambda kv: -len(kv[1]))[:20]:
            evs.sort(key=lambda x: x["dt"])
            best_win: list[dict[str, Any]] = []
            left = 0
            for right in range(len(evs)):
                while evs[right]["dt"] - evs[left]["dt"] > spray_window:
                    left += 1
                cand = evs[left : right + 1]
                if len({c["user"].lower() for c in cand}) > len({c["user"].lower() for c in best_win}):
                    best_win = cand
            users = sorted({e["user"] for e in best_win})
            if len(users) < 3 or len(best_win) < 5:
                continue
            refs = [f"evtx:{e['id']}" for e in best_win[:25]]
            db.upsert_rule_finding(
                rule_id="evtx_password_spray",
                entity_key=ip,
                title=f"Password spraying from {ip} across {len(users)} accounts",
                description=(
                    f"Source **{ip}** failed logons against {len(users)} distinct accounts ({', '.join(users[:15])}) "
                    f"within 15 minutes ({len(best_win)} failures total, {best_win[0]['ts']} – {best_win[-1]['ts']}).\n\n"
                    "Spraying a small number of common passwords across many accounts is a distinct attack pattern from single-account brute force."
                ),
                severity="high" if len(users) >= 5 else "medium",
                confidence="medium" if len(users) >= 5 else "low",
                category="credential_access",
                evidence_refs=refs,
                mitre=["T1110.003"],
                recommendation="Block or investigate the source IP, check for any successful logons from it and enforce MFA/lockout policies.",
            )
            created += 1
    db.conn.commit()
    return created


def _placeholder(value: Any) -> str:
    s = str(value or "").strip()
    return "" if s.lower() in {"", "-", "none", "n/a", "null", "unknown"} else s


def rule_account_changes(db: CaseDB) -> int:
    rows = db.conn.execute(
        "SELECT * FROM evtx_records WHERE event_id IN (4720,4722,4724,4725,4726,4728,4732,4756,4738,4767,4740) ORDER BY timestamp"
    ).fetchall()
    created = 0
    # Resolve SIDs via account-creation events where possible (4728/4732 events in the wild often contain '-' for MemberName).
    sid_map: dict[str, str] = {}
    for r in rows:
        if int(r["event_id"]) == 4720:
            d = _data(r)
            sid = _placeholder(d.get("TargetSid"))
            name = _placeholder(d.get("TargetUserName"))
            if sid and name:
                sid_map[sid.upper()] = name
    groups: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for r in rows:
        d = _data(r)
        eid = int(r["event_id"])
        if eid in {4728, 4732, 4756}:
            raw_member = _placeholder(d.get("MemberName"))
            sid = _placeholder(d.get("MemberSid"))
            member = raw_member.split("\\")[-1] if raw_member else (sid_map.get(sid.upper(), sid) if sid else "?")
            group = _placeholder(d.get("TargetUserName"))
            if not group:
                group = _placeholder(d.get("TargetSid")) or "unknown group"
            key = (f"{eid}:{member.lower()}:{group.lower()}", member)
        else:
            target = _placeholder(d.get("TargetUserName")) or "?"
            key = (f"{eid}:{target.lower()}", target)
        groups[key].append(r)
    for (ekey, target), evs in groups.items():
        eid = int(evs[0]["event_id"])
        refs = [f"evtx:{e['id']}" for e in evs[:20]]
        if eid in {4728, 4732, 4756}:
            d0 = _data(evs[0])
            raw_member = _placeholder(d0.get("MemberName"))
            sid = _placeholder(d0.get("MemberSid"))
            member = raw_member.split("\\")[-1] if raw_member else (sid_map.get(sid.upper(), sid) if sid else "?")
            group = _placeholder(d0.get("TargetUserName")) or _placeholder(d0.get("TargetSid")) or "unknown group"
            title = f"Account '{member}' added to group '{group}'"
            severity = "high"
            mitre = ["T1098", "T1078.002"]
            detail = f"{event_name(eid)} recorded {len(evs)} time(s); actor: {str(d0.get('SubjectUserName') or '?')}"
        else:
            sev_map = {4720: "high", 4722: "high", 4724: "medium", 4726: "high", 4725: "medium", 4738: "medium", 4767: "low", 4740: "info"}
            title_map = {4720: "created", 4722: "enabled", 4724: "password reset", 4725: "disabled", 4726: "deleted", 4738: "changed", 4767: "unlocked", 4740: "locked out"}
            title = f"User account '{target}' {title_map.get(eid, event_name(eid))}"
            severity = sev_map.get(eid, "medium")
            mitre = ["T1136.001", "T1098"] if eid in {4720, 4722} else ["T1098"]
            detail = f"{event_name(eid)} recorded {len(evs)} time(s); actor: {str(_data(evs[0]).get('SubjectUserName') or '?')}"
        desc = f"{detail}.\n\n" + "\n".join(f"- {e['timestamp']} {e['summary']}" for e in evs[:8])
        db.upsert_rule_finding(
            rule_id="evtx_account_change",
            entity_key=ekey,
            title=title,
            description=desc,
            severity=severity,
            confidence="medium",
            category="persistence" if eid in {4720, 4722, 4728, 4732, 4756} else "account_management",
            evidence_refs=_refs_limited(refs),
            mitre=list(mitre),
            recommendation="Correlate with change-management records and the actor account; verify group membership and disable unauthorized accounts.",
        )
        created += 1
    db.conn.commit()
    return created


KNOWN_SERVICE_TOOLS = re.compile(
    r"(?i)(?:psexec|psexesvc|paexec|remcom|csexec|smbexec|winexe|remcos|njrat|quasarrat|winvnc|tvnserver|screenconnect|connectwise|anydesk|teamviewer|ammyy|atera|rustdesk|ngrok|frpc?)"
)


def rule_service_installs(db: CaseDB) -> int:
    rows = db.conn.execute("SELECT * FROM evtx_records WHERE event_id IN (7045, 4697) ORDER BY timestamp").fetchall()
    created = 0
    grouped: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for r in rows:
        d = _data(r)
        name = str(d.get("ServiceName") or "?").strip()
        image = str(d.get("ImagePath") or d.get("ServiceFileName") or "").strip()
        grouped[(name.lower(), image.lower())].append(r)
    for (name_l, image_l), evs in grouped.items():
        d = _data(evs[0])
        name = str(d.get("ServiceName") or "?").strip()
        image = str(d.get("ImagePath") or d.get("ServiceFileName") or "").strip()
        suspicious_reasons: list[str] = []
        if KNOWN_SERVICE_TOOLS.search(name) or KNOWN_SERVICE_TOOLS.search(image):
            suspicious_reasons.append("service name/binary matches known lateral-movement or remote-access tooling")
        if image:
            low = image.lower().replace('"', "")
            if re.search(r"(?i)\\(?:temp|users\\public|programdata|appdata|downloads|windows\\temp)\\", image):
                suspicious_reasons.append("binary path is in a user-writable/temporary directory")
            if re.search(r"(?:\\|/)(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|msiexec)(?:\.exe)?(?: |$)", low):
                suspicious_reasons.append("service image is a script host/LOLBin")
            if image.startswith("\\\\") or re.match(r"^[A-Za-z]:\\[^\\]+\.(?:exe|dll|sys|bat|cmd|ps1)$", image):
                suspicious_reasons.append("binary sits at the root of a drive or on a UNC path")
            if re.search(r"(?i)\.(?:ps1|vbs|js|bat|cmd|hta)\b", image):
                suspicious_reasons.append("service image is a script file")
            pats = match_patterns(image)
            if pats:
                suspicious_reasons.append("pattern: " + ", ".join(p.title for p in pats[:2]))
        severity = "high" if suspicious_reasons else "medium"
        confidence = "high" if suspicious_reasons else "low"
        match_note = f" (observed {len(evs)} times; grouped by service name + image)" if len(evs) > 1 else ""
        desc = (
            f"Service **{name}** was installed{match_note}.\n\n"
            f"- Image: `{image or '-'}`\n- Type: {d.get('ServiceType') or '-'}\n- Start: {d.get('StartType') or '-'}\n"
            f"- Account: {d.get('AccountName') or d.get('ServiceAccount') or '-'}\n"
            f"- First/Last seen: {evs[0]['timestamp'] or '-'} → {evs[-1]['timestamp'] or '-'}\n"
            f"- Computer: {evs[0]['computer'] or '-'}\n"
        )
        if suspicious_reasons:
            desc += "\n**Suspicious indicators:** " + "; ".join(suspicious_reasons) + "."
        else:
            desc += "\nThe binary path looks like a standard system location; third-party software installers also create services, so verify against change records and file signer."
        db.upsert_rule_finding(
            rule_id="evtx_service_install",
            entity_key=f"{name_l}|{image_l}",
            title=f"Service installed: {name}" + (" (suspicious)" if suspicious_reasons else ""),
            description=desc,
            severity=severity,
            confidence=confidence,
            category="lateral_movement" if KNOWN_SERVICE_TOOLS.search(name + " " + image) else "persistence",
            evidence_refs=[f"evtx:{e['id']}" for e in evs[:20]],
            mitre=["T1543.003"] + (["T1021.002", "T1569.002"] if KNOWN_SERVICE_TOOLS.search(name + " " + image) else []),
            recommendation="Verify the service was authorised, check the binary on disk/memory (hash + signature) and remove it if not expected.",
        )
        created += 1
    db.conn.commit()
    return created


def rule_scheduled_tasks(db: CaseDB) -> int:
    rows = db.conn.execute("SELECT * FROM evtx_records WHERE event_id IN (4698, 4702) ORDER BY timestamp").fetchall()
    created = 0
    groups: dict[str, list[tuple[Any, str, str, list[SuspiciousPattern], bool]]] = defaultdict(list)
    for r in rows:
        d = _data(r)
        content = str(d.get("TaskContent") or "")
        name_m = re.search(r"<URI>\s*(.*?)\s*</URI>", content)
        name = (name_m.group(1) if name_m else "") or str(d.get("TaskName") or "").strip() or "Unknown task"
        pats = match_patterns(content)
        suspicious = bool(pats) or bool(re.search(r"(?i)(?:<Command>[^<]*(?:powershell|cmd\.exe|wscript|mshta|rundll32|certutil|bitsadmin|curl|wget)|\\temp\\|\\users\\public\\|programdata|https?://)", content))
        groups[name.lower()].append((r, name, content, pats, suspicious))
    for name_l, items in groups.items():
        evs = [it[0] for it in items]
        name = items[0][1]
        suspicious = any(it[4] for it in items)
        pats = [p for it in items for p in it[3]]
        severity = "high" if suspicious else "medium"
        confidence = "high" if suspicious else "low"
        first = items[0]
        d = _data(first[0])
        more = f"Observed {len(items)} times between {evs[0]['timestamp']} and {evs[-1]['timestamp']}." if len(items) > 1 else f"Observed at {evs[0]['timestamp']}."
        desc = (
            f"A scheduled task was created/updated via event(s) {', '.join(str(x) for x in sorted({int(e['event_id']) for e in evs}))}. {more}\n\n"
            f"- Task: `{name}`\n- User: {d.get('UserName') or d.get('SubjectUserName') or '-'}\n- Computer: {evs[0]['computer'] or '-'}\n"
            f"- Content excerpt: `{truncate(' '.join(first[2].split()), 900)}`\n"
        )
        if pats:
            desc += "\n**Matched suspicious patterns:** " + ", ".join(dict.fromkeys(p.title for p in pats[:6])) + "."
        db.upsert_rule_finding(
            rule_id="evtx_scheduled_task",
            entity_key=name_l,
            title=f"Scheduled task {'with suspicious action' if suspicious else 'created'}: {name}",
            description=desc,
            severity=severity,
            confidence=confidence,
            category="persistence",
            evidence_refs=[f"evtx:{e['id']}" for e in evs[:20]],
            mitre=["T1053.005"],
            recommendation="Inspect the task XML, action binary/arguments and author; confirm it was created by an approved installer or administrator.",
        )
        created += 1
    db.conn.commit()
    return created


def rule_defender_and_sysmon(db: CaseDB) -> int:
    created = 0
    # Defender detections
    rows = db.conn.execute("SELECT * FROM evtx_records WHERE event_id IN (1116, 1117, 1006) ORDER BY timestamp").fetchall()
    defender_groups: dict[str, list[Any]] = defaultdict(list)
    for r in rows:
        d = _data(r)
        threat = str(d.get("ThreatName") or d.get("Threat Name") or d.get("Threat") or "Unknown threat").strip()
        path = str(d.get("Path") or d.get("Path Name") or d.get("Process Name") or "").strip()
        defender_groups[f"{threat.lower()}|{path.lower()}"].append(r)
    for ekey, evs in defender_groups.items():
        d = _data(evs[0])
        threat = str(d.get("ThreatName") or d.get("Threat Name") or d.get("Threat") or "Unknown threat").strip()
        sev_raw = str(d.get("Severity") or d.get("Severity Name") or "").strip().lower()
        path = str(d.get("Path") or d.get("Path Name") or d.get("Process Name") or "").strip()
        action = str(d.get("Action") or d.get("Action Name") or "").strip()
        severity = "critical" if sev_raw.startswith("severe") else "high"
        fid = db.upsert_rule_finding(
            rule_id="evtx_defender_detection",
            entity_key=ekey,
            title=f"Microsoft Defender detection: {threat}",
            description=(
                f"Defender reported **{threat}**" + (f" (severity: {sev_raw})" if sev_raw else "")
                + f" in {len(evs)} event(s) ({evs[0]['timestamp'] or '-'} → {evs[-1]['timestamp'] or '-'}).\n\n"
                f"- Path/process: `{path or '-'}`\n- Action: {action or '-'}\n- Computer: {evs[0]['computer'] or '-'}\n"
                f"- Event IDs: {', '.join(str(x) for x in sorted({int(e['event_id']) for e in evs}))}"
            ),
            severity=severity,
            confidence="high",
            category="malware",
            evidence_refs=[f"evtx:{e['id']}" for e in evs[:20]],
            mitre=["T1204", "T1105"],
            recommendation="Quarantine/verify the host, retrieve the detected sample for analysis and check for additional persistence or lateral movement.",
        )
        created += 1 if fid else 0

    # Sysmon LSASS access (credential dumping)
    rows = db.conn.execute("SELECT * FROM evtx_records WHERE event_id = 10 ORDER BY timestamp").fetchall()
    lsass_groups: dict[str, list[tuple[Any, dict[str, Any], str, str]]] = defaultdict(list)
    for r in rows:
        d = _data(r)
        target = str(d.get("TargetImage") or "")
        if "lsass.exe" not in target.lower():
            continue
        access = str(d.get("GrantedAccess") or "").strip().lower().replace("0x", "")
        src_img = str(d.get("SourceImage") or "?")
        src_name = src_img.replace("/", "\\").split("\\")[-1].lower()
        high_risk_access = access in {"1010", "1410", "1438", "143a", "1fffff", "1f1fff", "1f2fff", "40", "1000"}
        trusted = src_img.lower().startswith(("c:\\windows\\system32\\", "c:\\program files\\windows defender\\", "c:\\programdata\\microsoft\\windows defender\\"))
        if trusted and not high_risk_access:
            continue
        if not high_risk_access and not src_name:
            continue
        lsass_groups[f"{src_name}|{access}"].append((r, d, src_img, access))
    for ekey, items in lsass_groups.items():
        r0, d0, src_img, access = items[0]
        fid = db.upsert_rule_finding(
            rule_id="evtx_sysmon_lsass_access",
            entity_key=ekey,
            title=f"Suspicious access to LSASS memory by {src_img.replace(chr(92), '/').split('/')[-1]}",
            description=(
                f"Sysmon ProcessAccess (event 10) shows `{src_img}` opening `lsass.exe` with GrantedAccess `0x{access or '?'}` "
                f"in {len(items)} event(s) ({items[0][0]['timestamp'] or '-'} → {items[-1][0]['timestamp'] or '-'}).\n\n"
                f"- Caller: {d0.get('CallerImage') or '-'}\n- Source user: {d0.get('User') or '-'}\n- Target: {d0.get('TargetImage') or '-'}"
                "\n\nLSASS memory access with credential-dumping access masks is a strong indicator of credential theft, although some EDR/backup tools also read LSASS."
            ),
            severity="high",
            confidence="medium",
            category="credential_access",
            evidence_refs=[f"evtx:{it[0]['id']}" for it in items[:20]],
            mitre=["T1003.001"],
            recommendation="Confirm the source binary is authorised security software; otherwise isolate the host, reset credentials that were present on it and acquire memory.",
        )
        created += 1 if fid else 0

    # Sysmon CreateRemoteThread
    rows = db.conn.execute("SELECT * FROM evtx_records WHERE event_id = 8 ORDER BY timestamp").fetchall()
    rthread_groups: dict[str, list[Any]] = defaultdict(list)
    for r in rows:
        d = _data(r)
        src_img = str(d.get("SourceImage") or "?")
        target = str(d.get("TargetImage") or "?")
        rthread_groups[f"{src_img.lower()}|{target.lower()}"].append(r)
    for ekey, evs in rthread_groups.items():
        d = _data(evs[0])
        src_img = str(d.get("SourceImage") or "?")
        target = str(d.get("TargetImage") or "?")
        fid = db.upsert_rule_finding(
            rule_id="evtx_sysmon_remote_thread",
            entity_key=ekey,
            title=f"Sysmon CreateRemoteThread: {src_img.replace(chr(92), '/').split('/')[-1]} -> {target.replace(chr(92), '/').split('/')[-1]}",
            description=f"Remote thread creation detected in {len(evs)} event(s) ({evs[0]['timestamp'] or '-'} → {evs[-1]['timestamp'] or '-'}).\n\n- Source: `{src_img}`\n- Target: `{target}`\n- Start address: {d.get('StartAddress') or '-'}\n- User: {d.get('User') or '-'}\n\nProcess injection is frequently used for defence evasion and privilege escalation, but some security products and debuggers also use remote threads.",
            severity="high",
            confidence="medium",
            category="defense_evasion",
            evidence_refs=[f"evtx:{e['id']}" for e in evs[:20]],
            mitre=["T1055"],
            recommendation="Identify both processes, inspect the target's memory (malfind) and confirm the source binary's legitimacy.",
        )
        created += 1 if fid else 0

    db.conn.commit()
    return created




def rule_kerberoasting(db: CaseDB) -> int:
    rows = db.conn.execute("SELECT * FROM evtx_records WHERE event_id = 4769 ORDER BY timestamp").fetchall()
    if not rows:
        return 0
    hits: dict[str, list[Any]] = defaultdict(list)
    for r in rows:
        d = _data(r)
        enctype = str(d.get("TicketEncryptionType") or "").lower()
        target = str(d.get("TargetUserName") or "").strip()
        service = str(d.get("ServiceName") or "").strip()
        if enctype == "0x17" and target and not target.endswith("$") and target.lower() != "krbtgt" and service.lower() != "krbtgt":
            hits[target.lower()].append(r)
    created = 0
    for user, evs in sorted(hits.items(), key=lambda kv: -len(kv[1]))[:20]:
        if len(evs) < 3:
            continue
        services = sorted({str(_data(e).get("ServiceName") or "?") for e in evs})
        if len(services) < 2:
            continue
        db.upsert_rule_finding(
            rule_id="evtx_kerberoasting",
            entity_key=user,
            title=f"Possible Kerberoasting: RC4 service tickets requested for '{user}'",
            description=(
                f"Kerberos service ticket requests (4769) using RC4 encryption (0x17) were observed for account **{user}** across "
                f"{len(services)} service(s) ({', '.join(services[:10])}) in {len(evs)} events.\n\n"
                "RC4 tickets for multiple SPNs can indicate Kerberoasting, especially for accounts with SPNs and weak service-account passwords. Older systems may legitimately request RC4."
            ),
            severity="medium",
            confidence="low",
            category="credential_access",
            evidence_refs=_refs_limited([f"evtx:{e['id']}" for e in evs]),
            mitre=["T1558.003"],
            recommendation="Confirm whether RC4 is expected in the domain; review SPN account password strength/rotation and monitor for anomalous 4769 bursts.",
        )
        created += 1
    db.conn.commit()
    return created


# ---------------------------------------------------------------------------
# cross-artifact suspicious pattern rule
# ---------------------------------------------------------------------------
def rule_suspicious_patterns(db: CaseDB) -> int:
    """Match command/content heuristics across EVTX, memory, disk and registry rows."""
    groups: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))

    # EVTX process creation / script block events
    inv = {str(k).lower(): k for k in PATTERN_BY_ID}
    for r in db.conn.execute("SELECT id, timestamp, channel, event_id, data_json, summary FROM evtx_records WHERE event_id IN (4688, 1, 4104, 4103)").fetchall():
        d = _data(r)
        text = extract_commandline(d)
        if not text:
            continue
        for pat in match_patterns(text):
            proc = extract_process_name(d)
            groups[pat.id]["evtx"].append({"ref": f"evtx:{r['id']}", "ts": r["timestamp"], "text": _short_cmd(text), "entity": proc})
    # Memory processes
    for r in db.conn.execute("SELECT id, pid, name, cmdline, create_time FROM memory_processes WHERE cmdline IS NOT NULL AND cmdline != ''").fetchall():
        text = str(r["cmdline"])
        for pat in match_patterns(text):
            groups[pat.id]["process"].append({"ref": f"process:{r['id']}", "ts": r["create_time"], "text": _short_cmd(text), "entity": f"{r['name'] or '?'} (PID {r['pid']})"})
    # Memory raw strings
    for r in db.conn.execute("SELECT id, pattern_id, offset, text FROM memory_string_hits").fetchall():
        pat_id = r["pattern_id"]
        if pat_id not in PATTERN_BY_ID:
            continue
        groups[pat_id]["strhit"].append({"ref": f"strhit:{r['id']}", "ts": None, "text": _short_cmd(r["text"]), "entity": f"offset {r['offset']}"})
    # Disk extracted files flagged by the disk parser
    for r in db.conn.execute("SELECT id, path, category, flags_json FROM disk_files WHERE flags_json IS NOT NULL AND flags_json != ''").fetchall():
        flags = json_loads(r["flags_json"], default=[])
        if not isinstance(flags, list):
            continue
        for flag in flags:
            if isinstance(flag, str) and flag.startswith("pattern:"):
                pat_id = flag.split(":", 1)[1]
                if pat_id in PATTERN_BY_ID:
                    groups[pat_id]["disk"].append({"ref": f"disk:{r['id']}", "ts": None, "text": r["path"], "entity": r["category"] or "file"})
    # Registry values (autostart-related categories)
    for r in db.conn.execute("SELECT id, hive, key_path, value_name, value_data, category FROM registry_entries WHERE category IN ('run_key','active_setup','appinit','winlogon')").fetchall():
        text = f"{r['value_name']} {r['value_data']}"
        for pat in match_patterns(text):
            groups[pat.id]["reg"].append({"ref": f"reg:{r['id']}", "ts": None, "text": _short_cmd(f"{r['key_path']}\\{r['value_name']} = {r['value_data']}"), "entity": r["category"] or "registry"})

    created = 0
    source_labels = {"evtx": "EVTX events", "process": "memory processes", "strhit": "memory strings", "disk": "extracted disk files", "reg": "registry values"}
    for pat_id, by_source in groups.items():
        pat: SuspiciousPattern = PATTERN_BY_ID[pat_id]
        refs: list[str] = []
        counts = {src: len(items) for src, items in by_source.items()}
        for src in ("evtx", "process", "disk", "reg", "strhit"):
            for item in by_source.get(src, []):
                refs.append(item["ref"])
        active_sources = [s for s in counts if counts[s] > 0]
        confidence = pat.confidence
        if len(active_sources) >= 2 and confidence == "medium":
            confidence = "high"
        lines: list[str] = []
        for src in ("evtx", "process", "strhit", "disk", "reg"):
            items = by_source.get(src, [])
            for item in items[:4]:
                when = f" [{item['ts']}]" if item.get("ts") else ""
                lines.append(f"- {source_labels[src]}{when}: {item['text']}")
            if len(items) > 4:
                lines.append(f"- … and {len(items) - 4} more {source_labels[src]}")
        coverage = ", ".join(f"{counts[s]} {source_labels[s]}" for s in ("evtx", "process", "strhit", "disk", "reg") if counts.get(s))
        desc = (
            f"{pat.description}\n\n**Evidence coverage:** {coverage}.\n\n"
            + "\n".join(lines[:18])
            + ("\n- …" if len(lines) > 18 else "")
            + "\n\nThis finding is heuristic and was generated deterministically from observed strings/command lines. "
            "Correlate with the surrounding timeline and legitimacy of the process/account before concluding malicious intent."
        )
        fid = db.upsert_rule_finding(
            rule_id=f"suspicious:{pat.id}",
            entity_key=pat.id,
            title=pat.title,
            description=desc,
            severity=pat.severity,
            confidence=confidence,
            category=pat.category,
            evidence_refs=_refs_limited(refs, 30),
            mitre=list(pat.mitre),
            recommendation=pat.recommendation,
        )
        created += 1 if fid else 0
    db.conn.commit()
    return created


# ---------------------------------------------------------------------------
# memory rules
# ---------------------------------------------------------------------------
def rule_memory_malfind(db: CaseDB) -> int:
    rows = db.conn.execute("SELECT * FROM memory_malfind ORDER BY process, pid").fetchall()
    if not rows:
        return 0
    groups: dict[tuple[str, int | None], list[Any]] = defaultdict(list)
    for r in rows:
        groups[((r["process"] or "?").lower(), r["pid"])].append(r)
    created = 0
    for (proc_l, pid), evs in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:40]:
        prot = {str(e["protection"] or "") for e in evs}
        rwx = any("EXECUTE_READWRITE" in p.upper() or "EXECUTE_WRITECOPY" in p.upper() for p in prot)
        name = evs[0]["process"] or "?"
        regions = "; ".join(f"{e['start_vpn']}-{e['end_vpn']} {e['protection'] or ''}".strip() for e in evs[:5])
        desc = (
            f"Volatility malfind reported {len(evs)} private executable memory region(s) in **{name}** (PID {pid}).\n\n"
            f"- Regions: {truncate(regions, 700)}\n- Protections: {', '.join(sorted(p for p in prot if p)) or '-'}\n"
            "- Malfind flags memory that is executable and not backed by a mapped file; this is consistent with code injection, "
            "packed/obfuscated code or JIT engines. Legitimate software (browsers, .NET, AV) can also trigger malfind, so "
            "validate with process lineage, command line and disk/network evidence."
        )
        if any(e["notes"] for e in evs):
            desc += f"\n- Notes: {truncate('; '.join(str(e['notes']) for e in evs if e['notes']), 300)}"
        db.upsert_rule_finding(
            rule_id="memory_malfind",
            entity_key=f"{proc_l}|{pid}",
            title=f"Executable private memory in {name} (PID {pid})",
            description=desc,
            severity="high" if rwx else "medium",
            confidence="medium",
            category="defense_evasion",
            evidence_refs=_refs_limited([f"malfind:{e['id']}" for e in evs]),
            mitre=["T1055", "T1027.002"],
            recommendation="Dump the process/region for reverse engineering, verify the process binary's signature/hash and inspect its parent, command line and network connections.",
        )
        created += 1
    db.conn.commit()
    return created


def rule_memory_hidden_processes(db: CaseDB) -> int:
    rows = db.conn.execute(
        "SELECT * FROM memory_processes WHERE source = 'psscan' ORDER BY name, pid"
    ).fetchall()
    if not rows:
        return 0
    names = sorted({f"{r['name']} (PID {r['pid']})" for r in rows})
    desc = (
        f"{len(rows)} process object(s) were found by pool scanning (psscan) but not in the active process list (pslist).\n\n"
        "- " + ", ".join(names[:30]) + (f" … +{len(names) - 30} more" if len(names) > 30 else "") + "\n\n"
        "Pool scanning also recovers **terminated** processes, so a psscan-only entry is not proof of a hidden/rootkit process. "
        "Prioritise entries whose creation time overlaps the incident window or whose name/path is otherwise suspicious. "
        "Cross-check against psxview-style discrepancies, parent/child relationships and memory strings."
    )
    db.upsert_rule_finding(
        rule_id="memory_hidden_process",
        entity_key="psscan_only",
        title="Processes visible only to pool scanning (pslist/psscan discrepancy)",
        description=desc,
        severity="medium",
        confidence="low",
        category="defense_evasion",
        evidence_refs=_refs_limited([f"process:{r['id']}" for r in rows], 30),
        mitre=["T1014", "T1055"],
        recommendation="Examine process creation times and command lines; recover terminated process context and compare with disk/EVTX execution evidence.",
    )
    db.conn.commit()
    return 1


def rule_memory_suspicious_process_names(db: CaseDB) -> int:
    """Known offensive tooling names and temp-directory execution (command patterns are covered separately)."""
    created = 0
    rows = db.conn.execute(
        "SELECT * FROM memory_processes WHERE suspicious = 1 AND source != 'psscan' ORDER BY name, pid"
    ).fetchall()
    known_groups: dict[str, list[Any]] = defaultdict(list)
    for r in rows:
        reason = str(r["suspicious_reason"] or "")
        if reason.startswith("Known offensive/credential tooling"):
            known_groups[(r["name"] or "?").lower()].append(r)
    for name_l, evs in known_groups.items():
        name = evs[0]["name"] or "?"
        db.upsert_rule_finding(
            rule_id="memory_known_tool",
            entity_key=name_l,
            title=f"Known offensive tooling process in memory: {name}",
            description=(
                f"Process name `{name}` matches known credential-access/offensive tooling, observed {len(evs)} time(s) in memory.\n\n"
                + "\n".join(f"- PID {e['pid']} path={e['path'] or '-'} cmd={truncate(e['cmdline'] or '', 240)}" for e in evs[:6])
                + "\n\nTool names can be renamed or spoofed; confirm by inspecting the binary/hash and network activity."
            ),
            severity="high",
            confidence="medium",
            category="credential_access",
            evidence_refs=_refs_limited([f"process:{e['id']}" for e in evs]),
            mitre=["T1003", "T1588.002"],
            recommendation="Isolate the host, acquire the process binary, identify the operator/source and reset potentially exposed credentials.",
        )
        created += 1

    # Execution from temporary / user-writable directories without a matching command pattern
    temp_groups: dict[str, list[Any]] = defaultdict(list)
    for r in rows:
        reason = str(r["suspicious_reason"] or "")
        if "temporary or user-writable directory" in reason:
            temp_groups[(r["name"] or "?").lower()].append(r)
    for name_l, evs in temp_groups.items():
        name = evs[0]["name"] or "?"
        cmd_pats = [p.title for e in evs for p in match_patterns(e["cmdline"] or "")]
        if cmd_pats:
            continue  # combined suspicious pattern rule covers the command line in detail
        db.upsert_rule_finding(
            rule_id="memory_temp_execution",
            entity_key=name_l,
            title=f"Process running from a temporary/user-writable location: {name}",
            description=(
                f"Process `{name}` has a path or command line pointing into a temporary, user-writable or public directory.\n\n"
                + "\n".join(f"- PID {e['pid']} path={e['path'] or '-'} cmd={truncate(e['cmdline'] or '', 260)}" for e in evs[:6])
                + "\n\nMalware frequently executes from %TEMP%, Downloads, Users\\Public or ProgramData, but installers and updaters can do the same; verify signature and parent process."
            ),
            severity="medium",
            confidence="medium",
            category="execution",
            evidence_refs=_refs_limited([f"process:{e['id']}" for e in evs]),
            mitre=["T1204", "T1036"],
            recommendation="Retrieve and hash the executable, confirm its signer and parent process, and correlate with disk/network evidence.",
        )
        created += 1
    db.conn.commit()
    return created


def rule_memory_network(db: CaseDB) -> int:
    rows = db.conn.execute("SELECT * FROM memory_connections").fetchall()
    if not rows:
        return 0
    suspicious_addrs: dict[tuple[str, str, int | None, str], list[Any]] = defaultdict(list)
    for r in rows:
        remote = str(r["remote_addr"] or "").strip()
        if not _is_public_ip(remote):
            continue
        port = r["remote_port"]
        proc = str(r["process"] or "?").strip()
        proc_l = proc.lower()
        state = str(r["state"] or "").upper()
        if state == "LISTENING":
            continue
        is_susp = port in SUSPICIOUS_PORTS or proc_l in LOLBIN_PROCESSES
        if not is_susp and r["pid"] is not None:
            prow = db.conn.execute(
                "SELECT suspicious FROM memory_processes WHERE evidence_id = ? AND pid = ? ORDER BY suspicious DESC LIMIT 1",
                (r["evidence_id"], r["pid"]),
            ).fetchone()
            is_susp = bool(prow and prow["suspicious"])
        if not is_susp:
            continue
        suspicious_addrs[(proc_l, remote, port, proc)].append(r)
    created = 0
    for (proc_l, remote, port, proc), evs in sorted(suspicious_addrs.items(), key=lambda kv: -len(kv[1]))[:40]:
        pids = sorted({e["pid"] for e in evs if e["pid"] is not None})
        ports = sorted({f"{e['remote_addr']}:{e['remote_port']}" for e in evs})
        desc = (
            f"Process **{proc}** (PID {', '.join(str(p) for p in pids) or '?'}) has {len(evs)} connection(s) to public endpoint(s): "
            f"{', '.join(ports[:10])}.\n\n"
            "- " + "\n- ".join(truncate(str(e["raw_json"] or ""), 240) for e in evs[:5]) + "\n\n"
            "This rule prioritises LOLBins/script interpreters, processes flagged as suspicious and connections to common C2/backdoor or lateral-movement ports. "
            "Correlate with DNS/proxy/firewall logs and the remote IP's reputation."
        )
        db.upsert_rule_finding(
            rule_id="memory_external_connection",
            entity_key=f"{proc_l}|{remote}|{port}",
            title=f"External connection from {proc} to {remote}:{port}",
            description=desc,
            severity="high" if proc_l in LOLBIN_PROCESSES or port in SUSPICIOUS_PORTS else "medium",
            confidence="medium",
            category="command_and_control",
            evidence_refs=_refs_limited([f"conn:{e['id']}" for e in evs]),
            mitre=["T1071", "T1571"],
            recommendation="Resolve/geolocate the remote endpoint, check proxy/DNS logs, capture a memory image of the process and block confirmed C2 infrastructure.",
        )
        created += 1
    db.conn.commit()
    return created


def rule_memory_services(db: CaseDB) -> int:
    rows = db.conn.execute("SELECT * FROM memory_services").fetchall()
    if not rows:
        return 0
    by_svc: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for r in rows:
        binary = str(r["binary"] or "").strip().strip('"')
        if not binary:
            continue
        low = binary.lower().replace("/", "\\")
        reasons = []
        if re.search(r"\\(?:temp|users\\public|programdata|appdata|downloads|windows\\temp)\\", low):
            reasons.append("binary in user-writable/temp directory")
        if re.search(r"(?:\\|/)(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?(?:\s|$)", low):
            reasons.append("binary is a script host/LOLBin")
        pats = match_patterns(binary)
        if pats:
            reasons.append("pattern: " + ", ".join(p.title for p in pats[:2]))
        if reasons:
            by_svc[((r["name"] or "?").lower(), binary.lower())].append((r, reasons))
    created = 0
    for (name_l, binary_l), items in sorted(by_svc.items(), key=lambda kv: -len(kv[1]))[:40]:
        r, reasons = items[0]
        desc = (
            f"Service **{r['name']}** in memory points to a suspicious binary path.\n\n"
            f"- Binary: `{r['binary'] or '-'}`\n- State: {r['state'] or '-'}\n- PID: {r['pid']}\n- Reasons: {'; '.join(reasons)}\n\n"
            "Service binaries in user-writable paths or invoking script hosts are rare for legitimate Windows services."
        )
        db.upsert_rule_finding(
            rule_id="memory_suspicious_service",
            entity_key=f"{name_l}|{binary_l}",
            title=f"Suspicious service binary path: {r['name']}",
            description=desc,
            severity="high",
            confidence="medium",
            category="persistence",
            evidence_refs=_refs_limited([f"service:{e['id']}" for e, _ in items]),
            mitre=["T1543.003"],
            recommendation="Locate the binary on disk, verify its signature and creation time, check the registry service definition and remove it if unauthorized.",
        )
        created += 1
    db.conn.commit()
    return created


# ---------------------------------------------------------------------------
# disk & registry rules
# ---------------------------------------------------------------------------
def rule_disk(db: CaseDB) -> int:
    created = 0
    rows = db.conn.execute(
        "SELECT * FROM disk_files WHERE category IN ('webshell','persistence','suspicious_script','executable_suspicious','credential_material','archive_suspicious') ORDER BY id"
    ).fetchall()
    web_no_content: list[Any] = []
    for r in rows:
        cat = r["category"]
        path = r["path"]
        flags = json_loads(r["flags_json"], default=[]) if r["flags_json"] else []
        if not isinstance(flags, list):
            flags = []
        pat_flags = [f.split(":", 1)[1] for f in flags if isinstance(f, str) and f.startswith("pattern:")]
        pats = [PATTERN_BY_ID[p] for p in pat_flags if p in PATTERN_BY_ID]
        ref = f"disk:{r['id']}"
        extra = (
            f"\n- Path: `{path}`\n- Size: {r['size']} bytes\n- Deleted: {'yes' if r['deleted'] else 'no'}\n"
            f"- Modified: {r['mtime'] or '-'}\n- Extracted: {r['extracted_path'] or '(not extracted)'}\n"
            f"- Flags: {', '.join(flags) if flags else '(none)'}\n"
        )
        if cat == "webshell":
            if "webshell_content" in flags:
                db.upsert_rule_finding(
                    rule_id="disk_webshell",
                    entity_key=path.lower(),
                    title=f"Potential web shell: {path}",
                    description=(
                        "A script file in a web-accessible directory contains code-execution or obfuscation primitives "
                        "frequently used by web shells (dynamic evaluation, shell execution, request-variable taint, encoded payloads)." + extra
                        + "\nAttackers commonly drop web shells after exploiting a web application to maintain access and execute commands."
                    ),
                    severity="high",
                    confidence="medium",
                    category="persistence",
                    evidence_refs=[ref],
                    mitre=["T1505.003", "T1059"],
                    recommendation="Preserve the file and web access logs, identify the upload vector and requests that invoked it, remove it and rotate application secrets.",
                )
                created += 1
            else:
                web_no_content.append(r)
            continue
        if cat == "persistence":
            if not flags:
                continue
            severe = bool(pat_flags) or "ssh_key_added" in flags or "suspicious_persistence_content" in flags
            low = path.lower()
            if "authorized_keys" in low:
                mitre = ["T1098.004"]
                label = "SSH authorized_keys entry"
            elif "cron" in low:
                mitre = ["T1053.003"]
                label = "cron persistence"
            elif "systemd" in low:
                mitre = ["T1543.002"]
                label = "systemd unit persistence"
            elif "startup" in low:
                mitre = ["T1547.001"]
                label = "Windows Startup folder persistence"
            elif "profile" in low or "bashrc" in low or "zshrc" in low:
                mitre = ["T1546.004"]
                label = "shell profile persistence"
            else:
                mitre = ["T1547"]
                label = "persistence/autostart file"
            desc = f"A {label} file was extracted from the disk image and flagged for review." + extra
            if pats:
                desc += "\n**Matched patterns:** " + "; ".join(f"{p.title} ({p.description})" for p in pats[:3])
            db.upsert_rule_finding(
                rule_id="disk_persistence_file",
                entity_key=path.lower(),
                title=f"Suspicious {label}: {path}",
                description=desc,
                severity="high" if severe else "medium",
                confidence="high" if (pat_flags or "suspicious_persistence_content" in flags or "ssh_key_added" in flags) else "medium",
                category="persistence",
                evidence_refs=[ref],
                mitre=mitre,
                recommendation="Review the referenced content and author; correlate with logon events around the file's modification time and remove unauthorized changes.",
            )
            created += 1
            continue
        # suspicious_script / executable_suspicious / credential_material / archive_suspicious
        severe = bool(pat_flags) or cat in {"credential_material", "archive_suspicious"}
        conf = "high" if pat_flags else "medium"
        labels = {
            "suspicious_script": "Script in a temporary/user-writable directory",
            "executable_suspicious": "Executable in a temporary/user-writable directory",
            "credential_material": "Credential material extracted from disk",
            "archive_suspicious": "Archive staged in a temporary/user-writable directory",
        }
        desc = f"{labels.get(cat, cat)}." + extra
        if pats:
            desc += "\n**Matched patterns:** " + "; ".join(p.title for p in pats[:4])
        mitre = []
        for p in pats:
            mitre.extend(p.mitre)
        if not mitre:
            mitre = ["T1105"] if cat in {"suspicious_script", "executable_suspicious", "archive_suspicious"} else ["T1552"]
        db.upsert_rule_finding(
            rule_id=f"disk_{cat}",
            entity_key=path.lower(),
            title=f"{labels.get(cat, cat)}: {path}",
            description=desc,
            severity="high" if severe else "medium",
            confidence=conf,
            category="execution" if cat in {"suspicious_script", "executable_suspicious"} else "credential_access",
            evidence_refs=[ref],
            mitre=_unique(mitre),
            recommendation="Inspect the extracted file, hash it against threat intelligence, and correlate its timestamp with execution evidence in EVTX/memory.",
        )
        created += 1

    if web_no_content:
        refs = [f"disk:{r['id']}" for r in web_no_content[:40]]
        paths = "\n".join(f"- {r['path']}" + (" (deleted)" if r["deleted"] else "") for r in web_no_content[:25])
        db.upsert_rule_finding(
            rule_id="disk_web_root_scripts",
            entity_key="web_scripts",
            title=f"Script files in web-accessible directories ({len(web_no_content)})",
            description=(
                f"{len(web_no_content)} script file(s) exist under web roots. No obvious web-shell primitives matched in the inspected content, "
                "but benign application code is very common in these directories. Review recent/deleted files first.\n\n" + paths
                + (f"\n- … +{len(web_no_content) - 25} more" if len(web_no_content) > 25 else "")
            ),
            severity="low",
            confidence="low",
            category="persistence",
            evidence_refs=refs,
            mitre=["T1505.003"],
            recommendation="Review files with recent modification times or suspicious names against application change history.",
        )
        created += 1
    db.conn.commit()
    return created


def rule_registry(db: CaseDB) -> int:
    created = 0
    rows = db.conn.execute(
        "SELECT * FROM registry_entries WHERE category IN ('run_key','winlogon','appinit','active_setup','defender_exclusion','defender_config','service','session_manager','lsa')"
    ).fetchall()
    groups: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for r in rows:
        cat = r["category"]
        name = str(r["value_name"] or "")
        data = str(r["value_data"] or "")
        key_path = str(r["key_path"] or "")
        hive = str(r["hive"] or "")
        low = (name + " " + data + " " + key_path).lower()
        reasons: list[str] = []
        keep = False
        if cat == "run_key":
            if name.lower() in {"(default)", "mrulist", "mru"}:
                continue
            if match_patterns(data) or re.search(r"(?i)\\(?:temp|users\\public|programdata|appdata|downloads)\\|powershell|wscript|mshta|rundll32|regsvr32|certutil|bitsadmin|\\cmd(?:\.exe)?\b|\.(?:vbs|js|hta|bat|ps1|scr)\b", data):
                reasons.append("autostart command points to a script/LOLBin or user-writable path")
                keep = True
        elif cat == "winlogon":
            std = {"userinit.exe", "explorer.exe", "c:\\windows\\system32\\userinit.exe,", "c:\\windows\\explorer.exe"}
            if name.lower() in {"userinit", "shell", "taskman", "appsetup"} and data.strip().lower() not in std and data.strip().lower().rstrip(",") not in {"c:\\windows\\system32\\userinit.exe", "c:\\windows\\explorer.exe", "explorer.exe"}:
                if data.strip():
                    reasons.append(f"non-standard Winlogon {name} value")
                    keep = True
        elif cat == "appinit":
            if name.lower().startswith("appinit_dlls") and data.strip() and data.strip() not in {"0", "(none)"}:
                reasons.append("AppInit_DLLs is configured")
                keep = True
            if name.lower() == "loadappinit_dlls" and data.strip() in {"1", "0x1"}:
                reasons.append("LoadAppInit_DLLs is enabled")
                keep = True
        elif cat == "active_setup":
            if name.lower() == "stubpath" and (match_patterns(data) or re.search(r"(?i)(?:https?://|\\temp\\|\\users\\public\\|powershell|cmd\.exe|wscript|mshta|rundll32|regsvr32|\.(?:vbs|js|hta|bat|ps1|exe)\b)", data)):
                reasons.append("Active Setup StubPath executes a suspicious command")
                keep = True
        elif cat == "defender_exclusion":
            reasons.append(f"Defender exclusion configured: {name if name != '(Default)' else data}")
            keep = True
        elif cat == "defender_config":
            if name.lower() in {"disablerealtimemonitoring", "disablebehaviormonitoring", "disableioavprotection", "disableantispyware", "disablescriptscanning"} and data.strip() not in {"0", "false", ""}:
                reasons.append(f"Defender protection disabled via registry: {name}={data}")
                keep = True
        elif cat == "service":
            try:
                obj = json.loads(data)
            except Exception:
                obj = {"image": data, "name": name}
            img = str(obj.get("image") or "")
            img_l = img.lower().replace('"', "")
            if re.search(r"(?i)\\(?:temp|users\\public|programdata|appdata|downloads)\\|powershell|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|\.(?:ps1|vbs|js|bat|cmd|hta)\b", img) or match_patterns(img):
                reasons.append(f"service {obj.get('name') or key_path} points to suspicious binary: {img}")
                keep = True
        elif cat == "session_manager":
            if name.lower() in {"bootexecute", "pendingfilerenameoperations"} and data.strip() and data.strip() not in {"autocheck autochk *", "autocheck autochk *\\x00"}:
                if name.lower() == "pendingfilerenameoperations":
                    # routine Windows updates use this; only flag when path looks suspicious
                    if match_patterns(data) or re.search(r"(?i)\\temp\\|\\users\\public\\|\\appdata\\|\.(?:exe|dll|sys|ps1|bat|vbs)", data):
                        reasons.append("PendingFileRenameOperations references a suspicious path")
                        keep = True
                else:
                    reasons.append("non-default BootExecute value")
                    keep = True
        elif cat == "lsa":
            if name.lower() in {"security packages", "authentication packages"} and data.strip():
                std_pkgs = {"kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "negoexts", "cloudap", "livessp", "credssp", "eku", "none", "ntlm", "negotiate"}
                listed = {x.strip().lower() for x in re.split(r"[\s,]+", data.strip()) if x.strip()}
                extra = listed - std_pkgs
                if extra:
                    reasons.append(f"unrecognised LSA package(s): {', '.join(sorted(extra))}")
                    keep = True
        if not keep:
            continue
        groups[(cat, f"{hive}|{key_path}|{name}|{data}")].append((r, reasons))
    for (cat, ekey), items in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1]))[:120]:
        r, reasons = items[0]
        name = str(r["value_name"] or "?")
        data = str(r["value_data"] or "")
        key_path = str(r["key_path"] or "")
        hive = str(r["hive"] or "")
        sev_map = {"defender_config": "high", "run_key": "high", "winlogon": "high", "appinit": "high", "active_setup": "high", "defender_exclusion": "medium", "service": "high", "session_manager": "medium", "lsa": "high"}
        mitre_map = {
            "run_key": ["T1547.001"], "winlogon": ["T1547.004"], "appinit": ["T1546.010"], "active_setup": ["T1547.014"],
            "defender_exclusion": ["T1562.001"], "defender_config": ["T1562.001"], "service": ["T1543.003"],
            "session_manager": ["T1546", "T1036"], "lsa": ["T1556"],
        }
        cat_label = {
            "run_key": "Registry Run key autostart", "winlogon": "Winlogon modification", "appinit": "AppInit_DLLs modification",
            "active_setup": "Active Setup persistence", "defender_exclusion": "Defender exclusion configured",
            "defender_config": "Defender protection disabled", "service": "Service with suspicious binary path",
            "session_manager": "Session Manager modification", "lsa": "LSA package modification",
        }.get(cat, cat)
        desc = (
            f"**{cat_label}** in hive `{hive}`.\n\n- Key: `{key_path}`\n- Value: `{name}` = `{truncate(data, 600)}`\n"
            f"- Reasons: {'; '.join(reasons)}\n\nRegistry autostarts and security-product exclusions are frequently used for persistence and defence evasion; verify against software inventory and change records."
        )
        db.upsert_rule_finding(
            rule_id=f"registry_{cat}",
            entity_key=ekey.lower(),
            title=f"{cat_label}: {name if cat != 'service' else key_path.split(chr(92))[-1]}",
            description=desc,
            severity=sev_map.get(cat, "medium"),
            confidence="medium" if cat in {"run_key", "winlogon", "appinit", "active_setup", "defender_exclusion", "service"} else "high",
            category="defense_evasion" if cat.startswith("defender") else "persistence",
            evidence_refs=[f"reg:{e['id']}" for e, _ in items][:20],
            mitre=mitre_map.get(cat, ["T1547"]),
            recommendation="Verify whether the modification is authorised; inspect the referenced binary/command, file timestamps and matching execution evidence.",
        )
        created += 1
    db.conn.commit()
    return created


def rule_cross_source_iocs(db: CaseDB) -> int:
    rows = db.conn.execute(
        """
        SELECT i.id, i.type, i.value, i.normalized, i.is_public, i.is_common, i.occurrence_count,
               COUNT(DISTINCT o.evidence_id) AS evidence_count,
               COUNT(DISTINCT o.source) AS source_count,
               GROUP_CONCAT(DISTINCT o.source) AS sources,
               GROUP_CONCAT(DISTINCT o.evidence_id) AS evidence_ids
        FROM iocs i JOIN ioc_occurrences o ON o.ioc_id = i.id
        WHERE i.is_public = 1 AND i.is_common = 0
          AND i.type IN ('ipv4','domain','sha256','sha1','md5','url')
        GROUP BY i.id
        HAVING evidence_count >= 2
        ORDER BY evidence_count DESC, i.occurrence_count DESC
        LIMIT 25
        """
    ).fetchall()
    created = 0
    for r in rows:
        ev_ids = [int(x) for x in str(r["evidence_ids"] or "").split(",") if x.strip().isdigit()]
        occ = db.conn.execute(
            "SELECT source, ref_table, ref_id, context, seen_at, evidence_id FROM ioc_occurrences WHERE ioc_id = ? ORDER BY seen_at LIMIT 8",
            (r["id"],),
        ).fetchall()
        lines = [f"- [{o['source']}] {o['context'] or ''}"[:280] for o in occ]
        sev = "high" if r["type"] in {"sha256", "sha1", "md5"} else "medium"
        kind = "file hash" if r["type"] in {"md5", "sha1", "sha256"} else "network indicator"
        db.upsert_rule_finding(
            rule_id="ioc_cross_source",
            entity_key=f"{r['type']}:{r['normalized']}",
            title=f"Cross-artifact {kind}: {r['value']}",
            description=(
                f"The {r['type']} indicator `{r['value']}` appears in **{r['evidence_count']} separate evidence items** "
                f"({r['occurrence_count']} occurrences across: {r['sources']}).\n\n" + "\n".join(lines)
                + "\n\nIndicators shared across independent artifacts (for example an IP in event logs and memory connections, or a hash on disk and in memory) are stronger leads than single-source matches."
            ),
            severity=sev,
            confidence="medium",
            category="correlation",
            evidence_refs=[f"ioc:{r['id']}"] + [f"evidence:{e}" for e in ev_ids[:8]],
            mitre=["T1071"] if r["type"] in {"ipv4", "domain", "url"} else [],
            recommendation="Pivot on this indicator across all evidence and external telemetry/logs; determine the earliest and latest observed activity.",
        )
        created += 1
    db.conn.commit()
    return created


# ---------------------------------------------------------------------------
# orchestrator
# ---------------------------------------------------------------------------
def run_all_detections(db: CaseDB) -> dict[str, int]:
    results: dict[str, int] = {}
    rules = [
        ("audit_log_cleared", rule_audit_log_cleared),
        ("external_logons", rule_external_logons),
        ("brute_force", rule_brute_force),
        ("account_changes", rule_account_changes),
        ("service_installs", rule_service_installs),
        ("scheduled_tasks", rule_scheduled_tasks),
        ("defender_sysmon", rule_defender_and_sysmon),
        ("kerberoasting", rule_kerberoasting),
        ("suspicious_patterns", rule_suspicious_patterns),
        ("memory_malfind", rule_memory_malfind),
        ("memory_hidden_processes", rule_memory_hidden_processes),
        ("memory_known_tools", rule_memory_suspicious_process_names),
        ("memory_network", rule_memory_network),
        ("memory_services", rule_memory_services),
        ("disk", rule_disk),
        ("registry", rule_registry),
        ("cross_source_iocs", rule_cross_source_iocs),
    ]
    for name, fn in rules:
        try:
            results[name] = int(fn(db) or 0)
        except Exception as exc:  # a broken rule must not abort the whole case
            results[name] = -1
            db.add_tool_run(None, "detections", plugin=name, status="error", error=f"{type(exc).__name__}: {exc}")
    db.conn.commit()
    return results
