"""Memory image analysis (.raw/.mem).

Primary engine: Volatility 3 (auto-detects Windows/Linux, runs a profile-based
plugin set, normalises key structures into SQLite).
Fallback/complement: GNU strings scan for IOCs and suspicious command lines so a
memory image still yields evidence even when Volatility symbols are unavailable.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from ..analysis.ioc import IOCIndex, MEM_STRING_TLDS, extract_iocs, is_private_or_local_ip
from ..analysis.suspicious import PATTERN_BY_ID, match_patterns
from ..db import CaseDB
from ..utils import (
    ensure_dir,
    find_executable,
    json_dumps,
    parse_timestamp,
    run_command,
    truncate,
    utc_now,
)

WINDOWS_PLUGINS: dict[str, list[tuple[str, str]]] = {
    "quick": [
        ("info", "windows.info.Info"),
        ("pslist", "windows.pslist.PsList"),
        ("cmdline", "windows.cmdline.CmdLine"),
        ("netscan", "windows.netscan.NetScan"),
        ("malfind", "windows.malfind.Malfind"),
    ],
    "standard": [
        ("info", "windows.info.Info"),
        ("pslist", "windows.pslist.PsList"),
        ("psscan", "windows.psscan.PsScan"),
        ("cmdline", "windows.cmdline.CmdLine"),
        ("netscan", "windows.netscan.NetScan"),
        ("malfind", "windows.malfind.Malfind"),
        ("svcscan", "windows.svcscan.SvcScan"),
        ("scheduled_tasks", "windows.scheduled_tasks.ScheduledTasks"),
    ],
    "full": [
        ("info", "windows.info.Info"),
        ("pslist", "windows.pslist.PsList"),
        ("psscan", "windows.psscan.PsScan"),
        ("cmdline", "windows.cmdline.CmdLine"),
        ("netscan", "windows.netscan.NetScan"),
        ("malfind", "windows.malfind.Malfind"),
        ("svcscan", "windows.svcscan.SvcScan"),
        ("scheduled_tasks", "windows.scheduled_tasks.ScheduledTasks"),
        ("dlllist", "windows.dlllist.DllList"),
        ("envars", "windows.envars.Envars"),
        ("userassist", "windows.registry.userassist.UserAssist"),
    ],
}

LINUX_PLUGINS: dict[str, list[tuple[str, str]]] = {
    "quick": [
        ("pslist", "linux.pslist.PsList"),
        ("sockstat", "linux.sockstat.Sockstat"),
        ("malfind", "linux.malfind.Malfind"),
    ],
    "standard": [
        ("pslist", "linux.pslist.PsList"),
        ("psscan", "linux.psscan.PsScan"),
        ("sockstat", "linux.sockstat.Sockstat"),
        ("malfind", "linux.malfind.Malfind"),
        ("bash", "linux.bash.Bash"),
        ("envars", "linux.envars.Envars"),
        ("lsmod", "linux.lsmod.Lsmod"),
        ("mountinfo", "linux.mountinfo.MountInfo"),
    ],
    "full": [
        ("pslist", "linux.pslist.PsList"),
        ("psscan", "linux.psscan.PsScan"),
        ("sockstat", "linux.sockstat.Sockstat"),
        ("malfind", "linux.malfind.Malfind"),
        ("bash", "linux.bash.Bash"),
        ("envars", "linux.envars.Envars"),
        ("lsmod", "linux.lsmod.Lsmod"),
        ("mountinfo", "linux.mountinfo.MountInfo"),
        ("elfs", "linux.elfs.Elfs"),
        ("lsof", "linux.lsof.Lsof"),
    ],
}

SUSPICIOUS_NAMES = {
    "mimikatz.exe", "mimikatz", "procdump.exe", "procdump64.exe", "psexec.exe", "psexec64.exe",
    "psexesvc.exe", "cobaltstrike.exe", "beacon.exe", "meterpreter.exe", "nc.exe", "ncat.exe",
    "pwdump.exe", "wce.exe", "lazagne.exe", "rubeus.exe", "sharphound.exe", "bloodhound.exe",
    "winpeas.exe", "winpeasany.exe", "linpeas.sh", "mimikatz64.exe", "kekeo.exe", "seatbelt.exe",
    "certipy.exe", "rclone.exe", "advanced_ip_scanner.exe", "netscan.exe",
}

MEM_STRING_PATTERN_IDS = (
    "encoded_powershell",
    "certutil_download",
    "bitsadmin_download",
    "shell_download_pipe",
    "lolbin_remote_payload",
    "credential_dumping",
    "shadow_copy_deletion",
    "audit_tamper",
    "registry_run_persistence",
    "lateral_movement_cmd",
    "linux_reverse_shell",
)

TEMP_EXEC_RE = re.compile(
    r"(?i)(?:\\|/)(?:temp|tmp|appdata\\local\\temp|users\\public|programdata|windows\\temp|downloads|dev/shm)(?:\\|/).+?\.(?:exe|dll|ps1|vbs|js|jse|bat|cmd|hta|scr|com|pif|sh|elf)\b"
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _pick(row: dict[str, Any], *names: str, default: Any = None) -> Any:
    if not isinstance(row, dict):
        return default
    if len(names) == 1 and names[0] in row:
        return row[names[0]]
    lower = {str(k).lower(): v for k, v in row.items()}
    for name in names:
        if name in row:
            return row[name]
        val = lower.get(name.lower())
        if val is not None:
            return val
    return default


def _int_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        s = str(value).strip()
        if not s or s.lower() in {"n/a", "none", "nan"}:
            return None
        return int(s, 0) if s.lower().startswith("0x") else int(float(s))
    except (TypeError, ValueError):
        return None


def _bool_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return 1 if value else 0
    s = str(value).strip().lower()
    if s in {"true", "1", "yes"}:
        return 1
    if s in {"false", "0", "no"}:
        return 0
    return None


def _flatten_vol_rows(rows: Any) -> list[dict[str, Any]]:
    """Flatten Volatility TreeGrid JSON (top-level list with __children)."""
    out: list[dict[str, Any]] = []

    def walk(items: Any) -> None:
        if isinstance(items, dict):
            items = [items]
        if not isinstance(items, list):
            return
        for row in items:
            if not isinstance(row, dict):
                continue
            children = row.get("__children")
            clean = {k: v for k, v in row.items() if k != "__children"}
            out.append(clean)
            if children:
                walk(children)

    walk(rows)
    return out


def parse_vol_json(stdout: str) -> list[dict[str, Any]] | None:
    """Extract the JSON array emitted by Volatility's JSON renderer.

    Returns [] for a valid empty result (e.g. malfind with no hits) and None
    when no JSON payload was produced at all.
    """
    text = (stdout or "").strip()
    if not text:
        return None
    idx_candidates = [i for i in (text.find("["), text.find("{")) if i >= 0]
    if not idx_candidates:
        return None
    start = min(idx_candidates)
    payload = text[start:]
    try:
        data = json.loads(payload)
    except ValueError:
        # Sometimes a trailing log line follows the array; decode the first value.
        try:
            data, _ = json.JSONDecoder().raw_decode(payload)
        except ValueError:
            return None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return None
    return _flatten_vol_rows(data)


def locate_volatility() -> str | None:
    return find_executable("vol")


def run_vol_plugin(
    vol_path: str,
    image: str,
    plugin: str,
    *,
    timeout: int = 240,
    offline: bool = False,
) -> dict[str, Any]:
    cmd = [vol_path, "-q", "-r", "json", "-f", str(image)]
    if offline:
        cmd.append("--offline")
    cmd.append(plugin)
    started = time.monotonic()
    res = run_command(cmd, timeout=timeout, max_output_bytes=256 * 1024 * 1024)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    res["duration_ms"] = elapsed_ms
    parsed = parse_vol_json(res.get("stdout", ""))
    res["rows"] = parsed if parsed is not None else []
    has_json = parsed is not None
    if res.get("timed_out"):
        res["error"] = f"plugin timed out after {timeout}s"
    elif res.get("returncode") == 0 and has_json:
        res["ok"] = True
        res["error"] = None
        return res
    elif not has_json:
        # Trim noisy banner/stacking lines from the stderr summary.
        lines = [ln.strip() for ln in (res.get("stderr") or "").splitlines() if ln.strip()]
        meaningful = [
            ln for ln in lines
            if not ln.startswith(("Volatility 3 Framework", "Progress:", "Stacking attempts", "PDB scanning"))
        ]
        res["error"] = truncate(" | ".join(meaningful[-4:]) or res.get("error") or "no JSON output from plugin", 500)
    res["ok"] = False
    return res


def _row_plugin_records(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if isinstance(r, dict)]


# ---------------------------------------------------------------------------
# normalisation
# ---------------------------------------------------------------------------
def normalize_windows_info(rows: list[dict[str, Any]]) -> dict[str, str]:
    info: dict[str, str] = {}
    for row in rows:
        key = _pick(row, "Variable", "Key", "Name")
        val = _pick(row, "Value", "Data")
        if key is not None:
            text = str(val) if val is not None else ""
            if text and len(text) < 4000:
                info[str(key)] = text
    return info


def normalize_processes(rows: list[dict[str, Any]], os_family: str = "windows") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows:
        if os_family == "windows":
            name = _pick(row, "ImageFileName", "Image", "Name")
            proc = {
                "pid": _int_or_none(_pick(row, "PID", "Pid")),
                "ppid": _int_or_none(_pick(row, "PPID", "Ppid")),
                "name": str(name).strip("\x00 ") if name is not None else None,
                "path": None,
                "cmdline": None,
                "threads": _int_or_none(_pick(row, "Threads")),
                "handles": _int_or_none(_pick(row, "Handles")),
                "session_id": _int_or_none(_pick(row, "SessionId", "Session ID")),
                "wow64": _bool_int(_pick(row, "Wow64")),
                "create_time": parse_timestamp(_pick(row, "CreateTime", "Created")),
                "exit_time": parse_timestamp(_pick(row, "ExitTime")),
            }
        else:
            name = _pick(row, "COMM", "Name", "Process Name")
            proc = {
                "pid": _int_or_none(_pick(row, "PID", "Pid")),
                "ppid": _int_or_none(_pick(row, "PPID", "Ppid")),
                "name": str(name).strip() if name is not None else None,
                "path": None,
                "cmdline": None,
                "threads": None,
                "handles": None,
                "session_id": None,
                "wow64": None,
                "create_time": parse_timestamp(_pick(row, "CREATION TIME", "CreateTime", "Created")),
                "exit_time": None,
                "uid": _int_or_none(_pick(row, "UID")),
            }
        if proc["pid"] is None and proc["name"] is None:
            continue
        out.append(proc)
    return out


def normalize_cmdlines(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        args = _pick(row, "Args", "CommandLine", "CmdLine")
        out.append(
            {
                "pid": _int_or_none(_pick(row, "PID", "Pid")),
                "process": _pick(row, "Process", "ImageFileName", "Name"),
                "args": None if args is None else str(args),
            }
        )
    return out


def normalize_connections(rows: list[dict[str, Any]], os_family: str = "windows") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows:
        if os_family == "windows":
            proto = _pick(row, "Proto", "Protocol")
            local_addr = _pick(row, "LocalAddr", "LocalAddress", "Source Addr")
            remote_addr = _pick(row, "ForeignAddr", "RemoteAddr", "Destination Addr")
            local_port = _int_or_none(_pick(row, "LocalPort", "LocalPort", "Source Port"))
            remote_port = _int_or_none(_pick(row, "ForeignPort", "RemotePort", "Destination Port"))
            pid = _int_or_none(_pick(row, "PID", "Pid"))
            process = _pick(row, "Owner", "Process", "Process Name")
            state = _pick(row, "State")
            created = parse_timestamp(_pick(row, "Created", "CreateTime"))
        else:
            proto = _pick(row, "Proto", "Protocol", "Type")
            local_addr = _pick(row, "Source Addr", "Source Address", "LocalAddr")
            remote_addr = _pick(row, "Destination Addr", "Destination Address", "ForeignAddr")
            local_port = _int_or_none(_pick(row, "Source Port", "LocalPort"))
            remote_port = _int_or_none(_pick(row, "Destination Port", "ForeignPort"))
            pid = _int_or_none(_pick(row, "PID", "Pid"))
            process = _pick(row, "Process Name", "Owner", "Process")
            state = _pick(row, "State", "Filter")
            created = parse_timestamp(_pick(row, "Created", "CreateTime"))
        if local_addr is None and remote_addr is None:
            continue
        out.append(
            {
                "pid": pid,
                "process": str(process).strip() if process is not None and str(process) != "N/A" else None,
                "proto": str(proto).strip() if proto is not None and str(proto) != "N/A" else None,
                "local_addr": str(local_addr).strip() if local_addr is not None and str(local_addr) != "N/A" else None,
                "local_port": local_port,
                "remote_addr": str(remote_addr).strip() if remote_addr is not None and str(remote_addr) != "N/A" else None,
                "remote_port": remote_port,
                "state": str(state).strip() if state is not None and str(state) != "N/A" else None,
                "created": created,
            }
        )
    return out


def normalize_malfind(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows:
        pid = _int_or_none(_pick(row, "PID", "Pid"))
        process = _pick(row, "Process", "ImageFileName", "Name")
        if pid is None and process is None:
            continue
        hexdump = _pick(row, "Hexdump", "HexDump", "Hexdump preview")
        disasm = _pick(row, "Disasm", "Disassembly", "Disassembly preview")
        out.append(
            {
                "pid": pid,
                "process": str(process).strip() if process is not None else None,
                "start_vpn": str(_pick(row, "Start VPN", "StartVPN", "Start") or "") or None,
                "end_vpn": str(_pick(row, "End VPN", "EndVPN", "End") or "") or None,
                "protection": str(_pick(row, "Protection") or "") or None,
                "commit_charge": str(_pick(row, "CommitCharge") or "") or None,
                "hexdump_preview": truncate(hexdump, 400) if hexdump is not None else None,
                "disassembly_preview": truncate(disasm, 500) if disasm is not None else None,
                "notes": truncate(_pick(row, "Notes") or "", 300) or None,
            }
        )
    return out


def normalize_services(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows:
        name = _pick(row, "Name", "ServiceName")
        binary = _pick(row, "Binary", "Binary (Registry)", "ImagePath")
        if name is None and binary is None:
            continue
        out.append(
            {
                "pid": _int_or_none(_pick(row, "PID", "Pid")),
                "name": str(name).strip() if name is not None else None,
                "display_name": str(_pick(row, "Display", "DisplayName") or "") or None,
                "state": str(_pick(row, "State") or "") or None,
                "service_type": str(_pick(row, "Type") or "") or None,
                "binary": str(binary).strip() if binary is not None else None,
            }
        )
    return out


# ---------------------------------------------------------------------------
# strings fallback
# ---------------------------------------------------------------------------
def scan_memory_strings(
    db: CaseDB,
    evidence_id: int,
    image: str | Path,
    ioc_index: IOCIndex,
    *,
    max_bytes: int = 0,
    timeout: int = 240,
) -> dict[str, Any]:
    """Stream GNU strings output, extracting IOCs and suspicious command lines."""
    strings_bin = shutil.which("strings")
    started = time.monotonic()
    result: dict[str, Any] = {
        "tool": "strings",
        "scanned_lines": 0,
        "ioc_matches": 0,
        "pattern_hits": 0,
        "timed_out": False,
        "error": None,
    }
    if not strings_bin:
        result["error"] = "GNU strings not found"
        tool_id = db.add_tool_run(evidence_id, "strings", status="skipped", error=result["error"])
        result["tool_run_id"] = tool_id
        return result

    # Register tool run first so string-derived IOC occurrences can reference it.
    tool_id = db.add_tool_run(evidence_id, "strings", plugin="ascii+utf16le", status="running")
    result["tool_run_id"] = tool_id
    seen_ioc_contexts: set[tuple[str, str]] = set()
    seen_hits: set[tuple[str, str]] = set()
    hits_per_pattern: dict[str, int] = {}
    # Hashes in raw memory are overwhelmingly random hex; keep only SHA-256 (rarer) from memory strings.
    # Hashes from events, disk files and suspicious hits are still captured.
    ioc_types = ["url", "ipv4", "domain", "sha256", "email"]
    deadline = started + max(30, timeout)

    def process_line(line: str, enc: str) -> None:
        if result["scanned_lines"] >= 4_000_000:
            return
        result["scanned_lines"] += 1
        m = re.match(r"^\s*(\d+)\s+(.+?)\s*$", line)
        if not m:
            return
        offset, text = int(m.group(1)), m.group(2)
        if len(text) < 6:
            return
        # Suspicious command / content patterns
        for pat in match_patterns(text, ids=MEM_STRING_PATTERN_IDS):
            if hits_per_pattern.get(pat.id, 0) >= 30:
                continue
            key = (pat.id, text[:300].lower())
            if key in seen_hits:
                continue
            seen_hits.add(key)
            hits_per_pattern[pat.id] = hits_per_pattern.get(pat.id, 0) + 1
            cur = db.conn.execute(
                "INSERT INTO memory_string_hits (evidence_id, pattern_id, offset, text) VALUES (?, ?, ?, ?)",
                (evidence_id, pat.id, offset, truncate(text, 600)),
            )
            hit_id = int(cur.lastrowid)
            result["pattern_hits"] += 1
            ioc_index.index_text(
                text,
                evidence_id=evidence_id,
                source=f"memory:strings:{enc}",
                ref_table="strhit",
                ref_id=hit_id,
                context=truncate(text, 240),
                types=["url", "ipv4", "domain", "sha256", "sha1", "md5"],
                max_iocs=12,
            )
        # General IOC extraction (bounded, de-duplicated per evidence)
        if len(seen_ioc_contexts) >= 2500:
            return
        if not any(ch in text for ch in (".", "/", "@", ":")) and len(text) < 32:
            return
        for ioc in extract_iocs(text, types=ioc_types, tld_allowlist=MEM_STRING_TLDS):
            key = (ioc["type"], ioc["normalized"])
            if key in seen_ioc_contexts:
                continue
            seen_ioc_contexts.add(key)
            ioc_index.add(
                ioc,
                evidence_id=evidence_id,
                source=f"memory:strings:{enc}",
                ref_table="tool",
                ref_id=tool_id,
                context=f"offset={offset} {truncate(text, 180)}",
                seen_at=None,
            )
            result["ioc_matches"] += 1

    for encoding, enc_label in (("s", "ascii"), ("l", "utf16le")):
        if time.monotonic() >= deadline:
            result["timed_out"] = True
            break
        cmd = [strings_bin, "-a", "-n", "6", "-t", "d", "-e", encoding]
        if max_bytes and max_bytes > 0:
            cmd.append(f"--bytes={int(max_bytes)}")
        cmd.append(str(image))
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except OSError as exc:
            result["error"] = str(exc)
            break
        # Hard wall-clock guard: if `strings` blocks on a huge image, kill it at the deadline.
        watchdog = threading.Timer(max(1.0, deadline - time.monotonic()), proc.kill)
        watchdog.daemon = True
        watchdog.start()
        killed_by_watchdog = False
        try:
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                if time.monotonic() > deadline:
                    result["timed_out"] = True
                    killed_by_watchdog = True
                    proc.kill()
                    break
                process_line(raw_line.decode("utf-8", "replace"), enc_label)
        finally:
            watchdog.cancel()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            if proc.stdout:
                proc.stdout.close()
            if (killed_by_watchdog or time.monotonic() >= deadline - 0.1) and proc.returncode not in (0, None):
                result["timed_out"] = True
    result["duration_ms"] = int((time.monotonic() - started) * 1000)
    status = "warning" if result["timed_out"] or result["error"] else "ok"
    summary = {
        "scanned_lines": result["scanned_lines"],
        "ioc_matches": result["ioc_matches"],
        "pattern_hits": result["pattern_hits"],
        "timed_out": result["timed_out"],
        "error": result["error"],
        "max_bytes": max_bytes or None,
    }
    db.conn.execute(
        "UPDATE tool_runs SET status = ?, error = ?, duration_ms = ?, row_count = ?, summary = ? WHERE id = ?",
        (
            status,
            result["error"],
            result["duration_ms"],
            result["ioc_matches"],
            json_dumps(summary),
            tool_id,
        ),
    )
    db.conn.commit()
    return result


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------
def _guess_os_from_banners(rows: list[dict[str, Any]]) -> str:
    text = " ".join(str(_pick(r, "Banner", "Banners", "Value", "Name") or "") for r in rows).lower()
    if "linux" in text or "ubuntu" in text or "debian" in text or "centos" in text or "kernel" in text:
        if "windows" not in text:
            return "linux"
    if "windows" in text or "ntbuild" in text or "nt kernel" in text or "microsoft" in text:
        return "windows"
    if "linux" in text:
        return "linux"
    return "unknown"


def _guess_os_from_bytes(image: Path) -> str:
    try:
        with open(image, "rb") as fh:
            head = fh.read(64 * 1024 * 1024)
        win = sum(head.count(sig) for sig in (b"Windows NT", b"Windows", b"\\SystemRoot\\", b"NTDLL.DLL", b"ntoskrnl.exe"))
        lin = head.count(b"Linux version ") + head.count(b"linux_banner")
        if lin > 2 and lin >= win:
            return "linux"
        if win:
            return "windows"
    except OSError:
        pass
    return "unknown"


def _run_and_record(
    db: CaseDB,
    evidence_id: int,
    vol_path: str,
    image: str,
    key: str,
    plugin: str,
    *,
    out_dir: Path,
    timeout: int,
    offline: bool,
) -> tuple[list[dict[str, Any]], int | None]:
    res = run_vol_plugin(vol_path, image, plugin, timeout=timeout, offline=offline)
    rows = res.get("rows") or []
    out_path = out_dir / f"{key}.json"
    if rows:
        out_path.write_text(json.dumps(rows, indent=1, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
    status = "ok" if res.get("ok") else ("timeout" if res.get("timed_out") else "error")
    err = None if res.get("ok") else res.get("error")
    summary = None
    if key == "info":
        summary = json_dumps(normalize_windows_info(rows))[:4000]
    elif rows:
        summary = f"{len(rows)} rows; columns: {', '.join(list(rows[0].keys())[:12])}"
    tool_id = db.add_tool_run(
        evidence_id,
        "volatility3",
        plugin=plugin,
        status=status,
        error=err,
        duration_ms=res.get("duration_ms"),
        row_count=len(rows),
        summary=summary,
        output_path=str(out_path) if rows else None,
    )
    return rows, tool_id


def parse_memory(
    db: CaseDB,
    evidence_id: int,
    image_path: str | Path,
    ioc_index: IOCIndex,
    *,
    artifacts_dir: str | Path,
    vol_profile: str = "standard",
    timeout: int = 240,
    offline: bool = False,
    max_string_bytes: int = 0,
    strings_timeout: int = 240,
    skip_strings: bool = False,
) -> dict[str, Any]:
    image = str(Path(image_path).resolve())
    ev_dir = ensure_dir(Path(artifacts_dir) / "memory" / f"ev_{evidence_id}")
    stats: dict[str, Any] = {
        "provider": "volatility3",
        "profile": vol_profile,
        "os_family": "unknown",
        "plugins": [],
        "processes": 0,
        "connections": 0,
        "malfind": 0,
        "services": 0,
        "string_hits": 0,
        "warnings": [],
    }
    vol_path = locate_volatility()
    rows: dict[str, list[dict[str, Any]]] = {}
    os_family = "unknown"

    if not vol_path:
        warn = "Volatility 3 CLI ('vol') not found; memory parsed with strings fallback only"
        stats["warnings"].append(warn)
        db.add_tool_run(evidence_id, "volatility3", status="skipped", error=warn)
    else:
        # 1) Detect the OS via banners, then fall back to heuristics.
        banner_res = run_vol_plugin(vol_path, image, "banners.Banners", timeout=min(120, max(30, timeout // 2)), offline=offline)
        if banner_res.get("rows"):
            db.add_tool_run(
                evidence_id,
                "volatility3",
                plugin="banners.Banners",
                status="ok" if banner_res.get("ok") else "error",
                error=None if banner_res.get("ok") else banner_res.get("error"),
                duration_ms=banner_res.get("duration_ms"),
                row_count=len(banner_res["rows"]),
                summary=truncate("; ".join(str(_pick(r, "Banner", "Value", "Name") or "") for r in banner_res["rows"][:8]), 800),
            )
            os_family = _guess_os_from_banners(banner_res["rows"])
        if os_family == "unknown":
            os_family = _guess_os_from_bytes(Path(image))
        if os_family == "unknown":
            # Try Windows info directly; if it succeeds the image is Windows.
            probe = run_vol_plugin(vol_path, image, "windows.info.Info", timeout=min(120, max(30, timeout // 2)), offline=offline)
            if probe.get("rows"):
                os_family = "windows"
                rows["info"] = probe["rows"]
                out_path = ev_dir / "info.json"
                out_path.write_text(json.dumps(probe["rows"], indent=1, default=str) + "\n", encoding="utf-8")
                db.add_tool_run(
                    evidence_id, "volatility3", plugin="windows.info.Info", status="ok",
                    duration_ms=probe.get("duration_ms"), row_count=len(probe["rows"]),
                    summary=json_dumps(normalize_windows_info(probe["rows"]))[:4000], output_path=str(out_path),
                )
            else:
                os_family = "windows"  # attempt Windows; failures are recorded per plugin
        stats["os_family"] = os_family

        plugin_set = WINDOWS_PLUGINS.get(vol_profile, WINDOWS_PLUGINS["standard"]) if os_family == "windows" else LINUX_PLUGINS.get(vol_profile, LINUX_PLUGINS["standard"])
        for key, plugin in plugin_set:
            if key in rows:
                continue  # already run during probing
            if os_family == "windows" and key == "scheduled_tasks" and vol_profile == "quick":
                continue
            plugin_rows, _tool_id = _run_and_record(
                db, evidence_id, vol_path, image, key, plugin,
                out_dir=ev_dir, timeout=timeout, offline=offline,
            )
            rows[key] = plugin_rows
            st = db.conn.execute(
                "SELECT status FROM tool_runs WHERE evidence_id = ? AND plugin = ? ORDER BY id DESC LIMIT 1",
                (evidence_id, plugin),
            ).fetchone()
            stats["plugins"].append({"key": key, "plugin": plugin, "rows": len(plugin_rows), "status": st["status"] if st else "?"})
            if st and st["status"] != "ok":
                stats["warnings"].append(f"{plugin}: {st['status']}")

    # 2) Normalise and persist whatever Volatility returned.
    now = utc_now()
    processes = normalize_processes(rows.get("pslist", []), os_family if os_family != "unknown" else "windows")
    psscan_procs = normalize_processes(rows.get("psscan", []), os_family if os_family != "unknown" else "windows")
    cmdlines = normalize_cmdlines(rows.get("cmdline", []))
    info = normalize_windows_info(rows.get("info", []))

    proc_map: dict[int, int] = {}
    ps_keys: set[tuple[int | None, str | None]] = set()
    for proc in processes:
        ps_keys.add((proc["pid"], proc["create_time"]))
        cur = db.conn.execute(
            "INSERT INTO memory_processes (evidence_id, pid, ppid, name, path, cmdline, threads, handles, session_id, wow64, create_time, exit_time, source, raw_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pslist', ?)",
            (
                evidence_id, proc["pid"], proc["ppid"], proc["name"], proc.get("path"), None,
                proc.get("threads"), proc.get("handles"), proc.get("session_id"), proc.get("wow64"),
                proc.get("create_time"), proc.get("exit_time"), json_dumps(proc),
            ),
        )
        if proc["pid"] is not None:
            proc_map.setdefault(proc["pid"], int(cur.lastrowid))
    for proc in psscan_procs:
        if (proc["pid"], proc["create_time"]) in ps_keys:
            continue
        # PIDs can be reused; if a PID exists but with a different creation time it is worth keeping.
        cur = db.conn.execute(
            "INSERT INTO memory_processes (evidence_id, pid, ppid, name, path, cmdline, threads, handles, session_id, wow64, create_time, exit_time, source, suspicious, suspicious_reason, raw_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'psscan', 1, ?, ?)",
            (
                evidence_id, proc["pid"], proc["ppid"], proc["name"], proc.get("path"), None,
                proc.get("threads"), proc.get("handles"), proc.get("session_id"), proc.get("wow64"),
                proc.get("create_time"), proc.get("exit_time"),
                "Visible to pool scanning (psscan) but absent from active process list (pslist); may be terminated/hidden",
                json_dumps(proc),
            ),
        )
        if proc["pid"] is not None and proc["pid"] not in proc_map:
            proc_map[proc["pid"]] = int(cur.lastrowid)

    for cmd in cmdlines:
        pid = cmd["pid"]
        args = cmd["args"]
        pname = str(cmd["process"]).strip() if cmd["process"] is not None else None
        if pid is not None and pid in proc_map:
            row_id = proc_map[pid]
            sets, vals = ["cmdline = ?"], [args]
            if pname and pname != "N/A":
                sets.append("path = ?")
                vals.append(pname)
            vals.append(row_id)
            db.conn.execute(f"UPDATE memory_processes SET {', '.join(sets)} WHERE id = ?", vals)
        elif pid is not None or pname:
            cur = db.conn.execute(
                "INSERT INTO memory_processes (evidence_id, pid, name, path, cmdline, source, raw_json) VALUES (?, ?, ?, ?, ?, 'cmdline', ?)",
                (evidence_id, pid, pname, pname, args, json_dumps(cmd)),
            )
            if pid is not None:
                proc_map[pid] = int(cur.lastrowid)

    # Flag suspicious processes (rule engine turns these flags into findings).
    for row in db.conn.execute("SELECT id, pid, name, path, cmdline, suspicious_reason FROM memory_processes WHERE evidence_id = ?", (evidence_id,)).fetchall():
        reasons: list[str] = []
        if row["suspicious_reason"]:
            reasons.append(row["suspicious_reason"])
        name = (row["name"] or "").strip().lower()
        if name in SUSPICIOUS_NAMES:
            reasons.append(f"Known offensive/credential tooling process name: {row['name']}")
        text = " ".join(x for x in (row["path"], row["cmdline"]) if x)
        pats = match_patterns(text)
        if pats:
            reasons.append("Suspicious command line: " + ", ".join(p.title for p in pats[:4]))
        if text and TEMP_EXEC_RE.search(text):
            reasons.append("Process path/command line executes from a temporary or user-writable directory")
        if reasons:
            db.conn.execute(
                "UPDATE memory_processes SET suspicious = 1, suspicious_reason = ? WHERE id = ?",
                ("; ".join(dict.fromkeys(reasons))[:1500], row["id"]),
            )
            ts = db.conn.execute("SELECT create_time FROM memory_processes WHERE id = ?", (row["id"],)).fetchone()
            if ts and ts["create_time"]:
                db.add_timeline(
                    evidence_id=evidence_id, ts=ts["create_time"], source="memory", kind="process_start",
                    summary=f"Process (suspicious): {row['name']} pid={row['pid']} cmd={truncate(text, 220)}",
                    entity=name or f"pid:{row['pid']}", ref_table="process", ref_id=row["id"],
                )
    stats["processes"] = db.conn.execute("SELECT COUNT(*) FROM memory_processes WHERE evidence_id = ?", (evidence_id,)).fetchone()[0]

    connections = normalize_connections(rows.get("netscan") or rows.get("sockstat") or [], os_family if os_family != "unknown" else "windows")
    for conn in connections:
        cur = db.conn.execute(
            "INSERT INTO memory_connections (evidence_id, pid, process, proto, local_addr, local_port, remote_addr, remote_port, state, created, raw_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                evidence_id, conn["pid"], conn["process"], conn["proto"], conn["local_addr"], conn["local_port"],
                conn["remote_addr"], conn["remote_port"], conn["state"], conn["created"], json_dumps(conn),
            ),
        )
        # Enrich missing owner names from process table
        if conn["process"] and conn["pid"] is not None:
            pass
        if conn["remote_addr"] and conn["remote_port"]:
            text = f"{conn['remote_addr']}:{conn['remote_port']} {conn['process'] or ''}".strip()
            ioc_index.index_text(
                text,
                evidence_id=evidence_id,
                source="memory:network",
                ref_table="conn",
                ref_id=int(cur.lastrowid),
                context=text[:240],
                timestamp=conn["created"],
                types=["ipv4", "domain"],
            )
    stats["connections"] = len(connections)

    malf = normalize_malfind(rows.get("malfind", []))
    for m in malf:
        m["raw"] = None
        db.conn.execute(
            "INSERT INTO memory_malfind (evidence_id, pid, process, start_vpn, end_vpn, protection, commit_charge, hexdump_preview, disassembly_preview, notes, raw_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                evidence_id, m["pid"], m["process"], m["start_vpn"], m["end_vpn"], m["protection"], m["commit_charge"],
                m["hexdump_preview"], m["disassembly_preview"], m["notes"], json_dumps({k: v for k, v in m.items() if k != "raw"}),
            ),
        )
    stats["malfind"] = len(malf)

    services = normalize_services(rows.get("svcscan", []))
    for svc in services:
        db.conn.execute(
            "INSERT INTO memory_services (evidence_id, pid, name, display_name, state, service_type, binary, raw_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (evidence_id, svc["pid"], svc["name"], svc["display_name"], svc["state"], svc["service_type"], svc["binary"], json_dumps(svc)),
        )
    stats["services"] = len(services)

    # Scheduled tasks / userassist / bash history stored as structured registry entries.
    for key, hive, category in (
        ("scheduled_tasks", "memory:scheduled_tasks", "scheduled_task"),
        ("userassist", "memory:userassist", "userassist"),
        ("bash", "memory:bash_history", "bash_history"),
    ):
        for row in rows.get(key, []):
            label = _pick(row, "Task Name", "Name", "Path", "Process", "Command") or "entry"
            db.conn.execute(
                "INSERT INTO registry_entries (evidence_id, hive, hive_path, key_path, value_name, value_data, value_type, category, raw_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    evidence_id, hive, None, str(label)[:500], category, truncate(json_dumps(row), 4000), "json", category, None,
                ),
            )
    if rows.get("bash"):
        for row in rows["bash"]:
            ts = parse_timestamp(_pick(row, "CommandTime", "Created"))
            if ts:
                db.add_timeline(
                    evidence_id=evidence_id, ts=ts, source="memory", kind="bash_command",
                    summary=f"Bash history pid={_pick(row, 'PID')} {truncate(_pick(row, 'Command') or '', 220)}",
                    entity="bash",
                )

    stats["info"] = info
    stats["string_scan"] = None
    # 3) Strings scan (fallback and IOC enrichment)
    if not skip_strings:
        scan = scan_memory_strings(
            db, evidence_id, image, ioc_index, max_bytes=max_string_bytes, timeout=strings_timeout
        )
        stats["string_scan"] = scan
        stats["string_hits"] = scan.get("pattern_hits", 0)
        if scan.get("error"):
            stats["warnings"].append(f"strings: {scan['error']}")
        if scan.get("timed_out"):
            stats["warnings"].append("strings scan timed out; results are partial")
    db.conn.commit()
    stats["first_timestamp"] = None
    stats["last_timestamp"] = None
    ts_row = db.conn.execute(
        "SELECT MIN(ts) AS lo, MAX(ts) AS hi FROM timeline WHERE evidence_id = ?", (evidence_id,)
    ).fetchone()
    if ts_row and ts_row["lo"]:
        stats["first_timestamp"], stats["last_timestamp"] = ts_row["lo"], ts_row["hi"]
    return stats


def inspect_memory_image(image: str | Path, vol_profile: str = "quick") -> dict[str, Any]:
    """Lightweight probe used by `doctor`; returns OS guess and banner rows."""
    vol_path = locate_volatility()
    if not vol_path:
        return {"error": "vol not found"}
    res = run_vol_plugin(vol_path, str(image), "banners.Banners", timeout=120)
    os_family = _guess_os_from_banners(res.get("rows") or []) if res.get("rows") else _guess_os_from_bytes(Path(image))
    return {"os_family": os_family, "banners": res.get("rows") or [], "error": res.get("error")}
