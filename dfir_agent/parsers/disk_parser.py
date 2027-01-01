"""Disk image analysis (.E01/.dd and raw disk overrides).

Pipeline:
  E01 -> optional streaming decompression via pyewf (libewf-python) -> raw cache
  partition table (mmls) -> filesystems (fsstat) -> recursive file listing (fls)
  targeted extraction (icat) -> registry parsing, EVTX processing, content scans.
Evidence files are always opened read-only; derived artifacts go to the case tree.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..analysis.ioc import IOCIndex
from ..analysis.suspicious import PATTERN_BY_ID, match_patterns
from ..db import CaseDB
from ..utils import (
    ensure_dir,
    find_executable,
    human_size,
    json_dumps,
    parse_timestamp,
    run_command,
    safe_filename,
    sha256_bytes,
    sha256_file,
    truncate,
    utc_now,
)
from .evtx_parser import import_evtx_file
from .registry_parser import classify_hive, parse_registry_hive

TSK_TOOLS = ("mmls", "fsstat", "fls", "icat")

REGISTRY_BASENAMES = {
    "sam", "system", "software", "security", "default", "ntuser.dat", "usrclass.dat", "amcache.hve",
    "syscache.hve", "bcd",
}
EVTX_PRIORITY = (
    "security.evtx", "system.evtx", "application.evtx", "sysmon", "powershell", "windowspowershell",
    "terminal-services", "terminalservices", "winrm", "defender", "taskscheduler", "wmi",
    "microsoft-windows-sysmon", "smbclient", "smbserver", "directory service",
)
WEB_ROOT_RE = re.compile(
    r"(?i)(?:^|/)(?:var/www|srv/www|usr/share/(?:nginx|apache2)/html|htdocs|httpdocs|wwwroot|inetpub/wwwroot|webapps|public_html|wp-content|wp-admin|wp-includes|uploads|cgi-bin)(?:/|$)"
)
SCRIPT_EXT = {"php", "php3", "php4", "php5", "phtml", "jsp", "jspx", "asp", "aspx", "ashx", "asmx", "cer", "cgi", "pl", "py", "rb", "sh"}
SCRIPT_EXT_ALL = SCRIPT_EXT | {"ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "bat", "cmd", "hta", "com", "scr"}
EXEC_EXT = {"exe", "dll", "sys", "scr", "com", "msi", "msp", "elf", "so", "bin", "ko", "ocx", "cpl"}
TEMP_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:tmp|var/tmp|dev/shm|users/public|programdata|windows/temp|windows/tasks|appdata/local/temp|downloads|recycler|\$recycle\.bin)(?:/|$)"
)
PERSISTENCE_PATTERNS = [
    (re.compile(r"(?i)^/etc/cron(?:\.d|tab|\.hourly|\.daily|\.weekly|\.monthly)?/"), "cron"),
    (re.compile(r"(?i)^/var/spool/cron/"), "cron"),
    (re.compile(r"(?i)^/etc/(?:rc\.local|rc\.d/|init\.d/|systemd/system/|profile\.d/|update-motd\.d/|ld\.so\.preload$)"), "system_startup"),
    (re.compile(r"(?i)^(?:/lib|/usr/lib)/systemd/(?:system|user)/"), "systemd"),
    (re.compile(r"(?i)^(?:/root|/home/[^/]+)/\.(?:bashrc|bash_profile|profile|zshrc|zprofile|bash_login)$"), "shell_profile"),
    (re.compile(r"(?i)^(?:/root|/home/[^/]+)/\.ssh/authorized_keys2?$"), "authorized_keys"),
    (re.compile(r"(?i)^(?:/root|/home/[^/]+)/\.ssh/(?:id_rsa|id_ed25519|id_ecdsa)$"), "ssh_private_key"),
    (re.compile(r"(?i)^(?:/root|/home/[^/]+)/\.(?:bash_history|zsh_history)$"), "shell_history"),
    (re.compile(r"(?i)/windows/start menu/programs/startup/"), "startup_folder"),
    (re.compile(r"(?i)/windows/system32/tasks/"), "scheduled_tasks_dir"),
    (re.compile(r"(?i)/users/[^/]+/appdata/roaming/microsoft/windows/start menu/programs/startup/"), "startup_folder"),
    (re.compile(r"(?i)(?:/etc/sudoers$|/etc/sudoers\.d/)"), "sudoers"),
]
SENSITIVE_PATTERNS = [
    (re.compile(r"(?i)^/etc/shadow-?$"), "shadow"),
    (re.compile(r"(?i)^/etc/passwd-?$"), "passwd"),
    (re.compile(r"(?i)/windows/system32/config/(?:sam|security)$"), "registry_hive"),
]
WEBSHELL_CONTENT_RE = re.compile(
    r"(?i)(?:eval\s*\(\s*(?:base64_decode|\$_(?:POST|GET|REQUEST|COOKIE))|assert\s*\(\s*\$_|shell_exec\s*\(|passthru\s*\(|system\s*\(\s*\$_|proc_open\s*\(|popen\s*\(|cmd\.exe\s*/c|powershell(?:\.exe)?\s+-enc|Request\.Form|Request\.QueryString|WScript\.Shell|FromBase64String\s*\()"
)


# ---------------------------------------------------------------------------
# EWF / E01
# ---------------------------------------------------------------------------
def is_ewf_path(path: str | Path) -> bool:
    p = Path(path)
    if p.suffix.lower() in {".e01", ".ex01", ".s01", ".l01"}:
        return True
    try:
        with open(p, "rb") as fh:
            return fh.read(8) == b"EVF\x09\x0d\x0a\xff\x00"
    except OSError:
        return False


def convert_ewf_to_raw(image_path: str | Path, raw_path: str | Path) -> dict[str, Any]:
    """Stream-decompress an E01/EWF set to a raw cache file using pyewf."""
    try:
        import pyewf
    except Exception as exc:
        raise RuntimeError(f"pyewf (libewf-python) not available: {exc}") from exc
    segments = pyewf.glob(str(image_path))
    if not segments:
        segments = [str(image_path)]
    handle = pyewf.open(segments, "r")
    meta: dict[str, Any] = {"segments": segments}
    try:
        try:
            media_size = int(handle.get_media_size())
        except Exception:
            media_size = int(getattr(handle, "media_size", 0) or 0)
        meta["media_size"] = media_size
        try:
            meta["header_values"] = dict(handle.get_header_values())
        except Exception:
            meta["header_values"] = {}
        try:
            meta["hash_values"] = dict(handle.get_hash_values())
        except Exception:
            meta["hash_values"] = {}
        out_path = Path(raw_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        free = shutil.disk_usage(out_path.parent).free
        if media_size and free < media_size + 64 * 1024 * 1024:
            raise RuntimeError(
                f"not enough disk space to cache E01 as raw: need {human_size(media_size)}, free {human_size(free)}"
            )
        written = 0
        with open(out_path, "wb") as out_fh:
            while True:
                buf = handle.read_buffer(4 * 1024 * 1024)
                if not buf:
                    break
                out_fh.write(buf)
                written += len(buf)
        meta["raw_size"] = written
        if media_size and written != media_size:
            raise RuntimeError(f"EWF stream size mismatch: wrote {written} bytes, media size is {media_size}")
        return meta
    finally:
        try:
            handle.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# classification
# ---------------------------------------------------------------------------
def classify_disk_path(path: str, *, is_dir: bool = False, name: str | None = None) -> str:
    """Assign a high-value forensic category (or 'other')."""
    p = (path or "").replace("\\", "/")
    if not p.startswith("/"):
        p = "/" + p
    low = p.lower()
    base = (name or os.path.basename(p)).strip().lower()
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    if is_dir:
        return "directory"
    if base.endswith(".evtx"):
        return "evtx"
    if base in REGISTRY_BASENAMES or base.endswith(".hve") or (base.startswith("ntuser.") or base.startswith("usrclass.")):
        if base.endswith((".log", ".log1", ".log2", ".regtrans-ms", ".blf")):
            return "other"
        return "registry_hive"
    if WEB_ROOT_RE.search(low) and ext in SCRIPT_EXT:
        return "webshell"
    for regex, tag in PERSISTENCE_PATTERNS:
        if regex.search(low):
            if tag == "sudoers":
                return "sensitive"
            return "persistence"
    if TEMP_PATH_RE.search(low) and ext in SCRIPT_EXT_ALL:
        return "suspicious_script"
    if TEMP_PATH_RE.search(low) and ext in EXEC_EXT:
        return "executable_suspicious"
    for regex, tag in SENSITIVE_PATTERNS:
        if regex.search(low):
            return "sensitive" if tag != "registry_hive" else "registry_hive"
    if base in {"history", "places.sqlite", "cookies", "login data", "web data", "logins.json", "key4.db"}:
        return "browser"
    if ext in {"pcap", "pcapng"}:
        return "capture"
    if ext in {"kdbx", "wallet.dat", "key", "pem", "pfx", "p12"}:
        return "credential_material"
    if ext in {"zip", "rar", "7z", "tar", "gz", "tgz", "xz", "bz2"} and TEMP_PATH_RE.search(low):
        return "archive_suspicious"
    return "other"


def _evtx_priority(path: str) -> int:
    low = path.lower()
    if any(k in low for k in ("security.evtx", "system.evtx", "application.evtx")):
        return 10
    if any(k in low for k in EVTX_PRIORITY):
        return 20
    return 40


def _category_priority(category: str, path: str) -> int:
    if category == "registry_hive":
        low = path.lower()
        if low.endswith(("/sam", "/system", "/software", "/security", "/ntuser.dat", "/usrclass.dat", "/default")):
            return 5
        return 15
    if category == "evtx":
        return _evtx_priority(path)
    if category in {"webshell", "persistence", "suspicious_script", "sensitive"}:
        return 20
    if category in {"executable_suspicious", "credential_material", "archive_suspicious"}:
        return 30
    return 60


def _parse_bodyfile_line(line: str) -> dict[str, Any] | None:
    """Parse a TSK bodyfile ('fls -m') line (MD5|name|inode|mode|uid|gid|size|a|m|c|cr)."""
    line = line.rstrip("\r\n")
    if not line:
        return None
    if "|" not in line:
        return None
    _md5, rest = line.split("|", 1)
    fields = rest.rsplit("|", 9)
    if len(fields) != 10:
        return None
    name, inode, mode, uid, gid, size, atime, mtime, ctime, crtime = fields
    if not inode.strip():
        return None
    deleted = False
    clean_name = name
    if clean_name.endswith(" (deleted)"):
        deleted = True
        clean_name = clean_name[: -len(" (deleted)")]
    elif "(deleted)" in clean_name:
        deleted = True
        clean_name = clean_name.replace(" (deleted)", "").replace("(deleted)", "")
    clean_name = clean_name.replace("\x00", "")

    def _num(val: str, is_int: bool = False) -> Any:
        v = val.strip()
        if not v or v == "0":
            return None
        try:
            return int(v) if is_int else int(float(v))
        except ValueError:
            return None

    mode_type = mode[:1] if mode else ""
    return {
        "name": clean_name,
        "inode": inode.strip(),
        "mode": mode.strip(),
        "mode_type": mode_type,
        "uid": _num(uid, True),
        "gid": _num(gid, True),
        "size": _num(size, True),
        "atime": parse_timestamp(_num(atime)) if _num(atime) else None,
        "mtime": parse_timestamp(_num(mtime)) if _num(mtime) else None,
        "ctime": parse_timestamp(_num(ctime)) if _num(ctime) else None,
        "crtime": parse_timestamp(_num(crtime)) if _num(crtime) else None,
        "deleted": deleted,
    }


def _parse_mmls(stdout: str) -> list[dict[str, Any]]:
    """Parse `mmls` output.

    Example row: ``002:  000:000   0000000001   0000000350   0000000350   Linux (0x83)``
    Rows with slot ``Meta`` / ``-------`` are metadata/unallocated and skipped.
    """
    parts: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        m = re.match(r"^\s*(\d+):\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*?)\s*$", line)
        if not m:
            continue
        idx, slot, start, end, length, desc = m.groups()
        desc_l = desc.strip()
        if not re.fullmatch(r"\d+:\d+", slot):
            continue
        if desc_l.lower() in {"unallocated", "meta", "-------"} or desc_l.startswith(("Primary Table", "Extended Table", "Safety Table")):
            continue
        parts.append(
            {
                "slot": f"{idx}:{slot}",
                "start": int(start),
                "end": int(end),
                "length": int(length),
                "description": desc_l,
            }
        )
    return parts


def _fs_type_from_fsstat(stdout: str) -> str | None:
    m = re.search(r"File System Type:\s*(.+)", stdout)
    if not m:
        return None
    return m.group(1).strip()


# ---------------------------------------------------------------------------
# main entry
# ---------------------------------------------------------------------------
def parse_disk(
    db: CaseDB,
    evidence_id: int,
    image_path: str | Path,
    ioc_index: IOCIndex,
    *,
    artifacts_dir: str | Path,
    subtype: str | None = None,
    max_files: int = 250_000,
    max_extract_bytes: int = 512 * 1024 * 1024,
    keep_cache: bool = False,
    max_extracted_files: int = 300,
    extraction_timeout: int = 180,
) -> dict[str, Any]:
    image = str(Path(image_path).resolve())
    artifacts = Path(artifacts_dir)
    case_dir = artifacts.resolve().parent
    disk_dir = ensure_dir(artifacts / "disk" / f"ev_{evidence_id}")
    cache_dir = ensure_dir(artifacts / "disk" / "cache")
    stats: dict[str, Any] = {
        "subtype": subtype or ("ewf" if is_ewf_path(image) else "raw"),
        "working_image": image,
        "converted_from_ewf": False,
        "filesystems": [],
        "files": 0,
        "truncated": False,
        "extracted": 0,
        "extracted_bytes": 0,
        "extracted_evtx": 0,
        "duplicate_evtx_skipped": 0,
        "evtx_records": 0,
        "registry_hives": 0,
        "registry_entries": 0,
        "warnings": [],
        "extraction_errors": 0,
    }
    missing_tsk = [t for t in TSK_TOOLS if not find_executable(t)]
    if missing_tsk:
        err = f"missing Sleuth Kit tools: {', '.join(missing_tsk)}"
        stats["warnings"].append(err)
        db.add_tool_run(evidence_id, "sleuthkit", status="error", error=err)
        return stats

    working_image = image
    converted_raw: Path | None = None
    ewf_meta: dict[str, Any] = {}
    # Prefer pyewf conversion for E01/EWF because system libewf may be too old for EWF2.
    if stats["subtype"] == "ewf" or is_ewf_path(image):
        raw_cache = cache_dir / f"ev_{evidence_id}.raw"
        try:
            ewf_meta = convert_ewf_to_raw(image, raw_cache)
            converted_raw = raw_cache
            working_image = str(raw_cache)
            stats["converted_from_ewf"] = True
            stats["working_image"] = working_image
            stats["ewf"] = ewf_meta
            db.add_tool_run(
                evidence_id, "pyewf", plugin="ewf_to_raw", status="ok",
                row_count=len(ewf_meta.get("segments") or []),
                summary=truncate(
                    f"segments={len(ewf_meta.get('segments') or [])} media_size={ewf_meta.get('media_size')} "
                    f"header_hash={ewf_meta.get('hash_values')} header={ewf_meta.get('header_values')}",
                    1000,
                ),
            )
        except Exception as exc:
            warn = f"EWF conversion via pyewf failed ({truncate(str(exc), 200)}); trying TSK directly on original E01"
            stats["warnings"].append(warn)
            db.add_tool_run(evidence_id, "pyewf", plugin="ewf_to_raw", status="error", error=truncate(str(exc), 500))
            working_image = image
            converted_raw = None

    try:
        # ------------------------------------------------------------ mmls
        mmls_res = run_command(["mmls", working_image], timeout=120)
        parts = _parse_mmls(mmls_res.get("stdout", "")) if mmls_res.get("ok") else []
        db.add_tool_run(
            evidence_id, "mmls", status="ok" if mmls_res.get("ok") else "warning",
            error=None if mmls_res.get("ok") else truncate(mmls_res.get("error") or "mmls returned no partition table", 300),
            row_count=len(parts),
            summary="; ".join(f"{p['slot']} start={p['start']} len={p['length']} {p['description']}" for p in parts[:8]) or "No partition table detected",
        )
        candidates: list[dict[str, Any]] = []
        total_files = 0
        truncated = False

        fs_targets: list[dict[str, Any]] = []
        if parts:
            # Validate each partition by attempting fsstat.
            for idx, part in enumerate(parts):
                fsr = run_command(["fsstat", "-o", str(part["start"]), working_image], timeout=120)
                fstype = _fs_type_from_fsstat(fsr.get("stdout", "")) if fsr.get("ok") else None
                if fstype:
                    fs_targets.append(
                        {
                            "slot": part["slot"],
                            "offset": part["start"],
                            "length": part["length"],
                            "description": part["description"],
                            "fs_type": fstype,
                            "raw_part": part,
                        }
                    )
        if not fs_targets:
            # Whole-image filesystem (superfloppy / raw volume) fallback.
            fsr = run_command(["fsstat", working_image], timeout=120)
            fstype = _fs_type_from_fsstat(fsr.get("stdout", "")) if fsr.get("ok") else None
            if fstype:
                fs_targets.append(
                    {
                        "slot": "fs",
                        "offset": 0,
                        "length": None,
                        "description": "Whole-image filesystem",
                        "fs_type": fstype,
                        "raw_part": None,
                    }
                )

        if not fs_targets:
            warn = "No supported filesystem found by Sleuth Kit"
            stats["warnings"].append(warn)
            db.add_tool_run(evidence_id, "fsstat", status="warning", error=warn)
            return stats

        for pidx, tgt in enumerate(fs_targets):
            cur = db.conn.execute(
                "INSERT INTO disk_partitions (evidence_id, partition_index, slot, start_sector, length_sectors, description, fs_type, fs_offset_sectors, raw_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    evidence_id, pidx, tgt["slot"], tgt["offset"], tgt["length"], tgt["description"],
                    tgt["fs_type"], tgt["offset"], json_dumps(tgt.get("raw_part") or tgt),
                ),
            )
            part_id = int(cur.lastrowid)
            stats["filesystems"].append({"slot": tgt["slot"], "offset": tgt["offset"], "fs_type": tgt["fs_type"]})
            offset = int(tgt["offset"])
            # ------------------------------------------------------------ fls
            fls_res = run_command(
                ["fls", "-o", str(offset), "-r", "-p", "-m", "/", working_image],
                timeout=600,
                max_output_bytes=1024 * 1024 * 1024,
            )
            entry_count = 0
            for line in fls_res.get("stdout", "").splitlines():
                rec = _parse_bodyfile_line(line)
                if not rec:
                    continue
                mode_type = rec["mode_type"]
                if mode_type in {"v", "V"} or "$OrphanFiles" in rec["name"]:
                    continue  # virtual metadata rows
                if total_files >= max_files:
                    truncated = True
                    break
                path = rec["name"]
                if not path.startswith("/"):
                    path = "/" + path
                is_dir = mode_type in {"d", "D"}
                category = classify_disk_path(path, is_dir=is_dir, name=os.path.basename(path))
                base_for_extract = os.path.basename(path)
                insert = db.conn.execute(
                    "INSERT INTO disk_files (evidence_id, partition_id, fs_offset, inode, path, name, size, mode, is_dir, deleted, uid, gid, atime, mtime, ctime, crtime, category) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        evidence_id, part_id, offset, rec["inode"], truncate(path, 2000), truncate(base_for_extract, 400),
                        rec["size"], rec["mode"], 1 if is_dir else 0, 1 if rec["deleted"] else 0,
                        rec["uid"], rec["gid"], rec["atime"], rec["mtime"], rec["ctime"], rec["crtime"], category,
                    ),
                )
                file_id = int(insert.lastrowid)
                total_files += 1
                entry_count += 1
                if not is_dir and rec["size"] is not None and rec["size"] > 0 and category not in {"other", "directory", "browser", "capture"}:
                    candidates.append(
                        {
                            "file_id": file_id,
                            "inode": rec["inode"],
                            "offset": offset,
                            "path": path,
                            "name": base_for_extract,
                            "size": rec["size"],
                            "deleted": rec["deleted"],
                            "category": category,
                            "mtime": rec["mtime"],
                            "priority": _category_priority(category, path),
                            "partition_index": pidx,
                        }
                    )
                # Cap candidates by keeping the best ones if the list grows huge.
                if len(candidates) > 5000:
                    candidates.sort(key=lambda c: (c["priority"], c["size"] or 0))
                    candidates = candidates[:2000]
            db.add_tool_run(
                evidence_id, "fls", status="ok" if fls_res.get("ok") else "warning",
                error=None if fls_res.get("ok") else truncate(fls_res.get("error") or "", 300),
                row_count=entry_count,
                summary=f"partition={tgt['slot']} offset={offset} fs={tgt['fs_type']} entries={entry_count}",
            )
            if truncated:
                break
        stats["files"] = total_files
        stats["truncated"] = truncated
        if truncated:
            stats["warnings"].append(f"file listing truncated at {max_files} entries")
        db.conn.commit()

        # ------------------------------------------------------- extraction
        candidates.sort(key=lambda c: (c["priority"], c["size"] or 0))
        budget = int(max_extract_bytes)
        used = 0
        extracted_n = 0
        skipped_budget = 0
        evtx_files: list[dict[str, Any]] = []
        registry_files: list[dict[str, Any]] = []
        for cand in candidates:
            if extracted_n >= max_extracted_files:
                skipped_budget += 1
                continue
            cat = cand["category"]
            size = int(cand["size"] or 0)
            per_limit = {
                "registry_hive": 256 * 1024 * 1024,
                "evtx": 128 * 1024 * 1024,
                "webshell": 5 * 1024 * 1024,
                "persistence": 4 * 1024 * 1024,
                "suspicious_script": 4 * 1024 * 1024,
                "sensitive": 4 * 1024 * 1024,
                "executable_suspicious": 40 * 1024 * 1024,
                "credential_material": 4 * 1024 * 1024,
                "archive_suspicious": 64 * 1024 * 1024,
            }.get(cat, 8 * 1024 * 1024)
            if size > per_limit or size == 0:
                skipped_budget += 1
                continue
            if used + size > budget:
                skipped_budget += 1
                continue
            out_dir = ensure_dir(disk_dir / f"p{cand['partition_index']}")
            out_file = out_dir / f"{safe_filename(cand['inode'], 'inode')}_{safe_filename(cand['name'], 'file')}"
            res = run_command(
                ["icat", "-o", str(cand["offset"]), working_image, cand["inode"]],
                timeout=extraction_timeout,
                stdout_path=str(out_file),
            )
            if not res.get("ok") or not out_file.exists():
                try:
                    if out_file.exists() and out_file.stat().st_size == 0:
                        out_file.unlink()
                except OSError:
                    pass
                stats["extraction_errors"] += 1
                continue
            actual_size = out_file.stat().st_size
            used += actual_size
            extracted_n += 1
            digest = sha256_file(out_file)
            rel = str(out_file.resolve().relative_to(case_dir.resolve())) if str(out_file.resolve()).startswith(str(case_dir.resolve())) else str(out_file)
            db.conn.execute(
                "UPDATE disk_files SET extracted_path = ?, sha256 = ?, size = ? WHERE id = ?",
                (rel, digest, actual_size, cand["file_id"]),
            )
            cand["extracted_path"] = rel
            cand["abs_path"] = str(out_file)
            cand["sha256"] = digest
            if cat == "evtx":
                evtx_files.append(cand)
            elif cat == "registry_hive":
                registry_files.append(cand)
        stats["extracted"] = extracted_n
        stats["extracted_bytes"] = used
        if skipped_budget:
            stats["warnings"].append(
                f"{skipped_budget} high-value file(s) were not extracted due to per-file/size/count limits (extracted {used} bytes)"
            )
        db.conn.commit()

        # ------------------------------------------------ EVTX from disk
        seen_evtx_hashes: set[str] = set()
        for cand in evtx_files:
            src = cand["abs_path"]
            digest = cand.get("sha256")
            # If the exact same log was already supplied as a standalone EVTX artifact, do not
            # re-import it (avoids doubled event counts and duplicate findings/timeline entries).
            dup = None
            if digest:
                dup = db.conn.execute(
                    "SELECT id FROM evidence WHERE kind = 'evtx' AND sha256 = ? AND id != ? LIMIT 1",
                    (digest, evidence_id),
                ).fetchone()
            if dup or (digest and digest in seen_evtx_hashes):
                stats["duplicate_evtx_skipped"] += 1
                note = f"duplicate_evtx_of_evidence:{dup['id']}" if dup else "duplicate_evtx_in_image"
                try:
                    existing_flags = json.loads(
                        db.conn.execute("SELECT flags_json FROM disk_files WHERE id = ?", (cand["file_id"],)).fetchone()[0] or "[]"
                    )
                except Exception:
                    existing_flags = []
                existing_flags = list(dict.fromkeys(list(existing_flags) + [note]))
                db.conn.execute("UPDATE disk_files SET flags_json = ? WHERE id = ?", (json_dumps(existing_flags), cand["file_id"]))
                db.add_tool_run(
                    evidence_id, "evtx_parser", plugin="disk-extracted", status="skipped",
                    row_count=0, error=None,
                    summary=f"{cand['path']} skipped: byte-identical EVTX already parsed as {note}",
                )
                continue
            if digest:
                seen_evtx_hashes.add(digest)
            try:
                ev = import_evtx_file(
                    db, evidence_id, src, ioc_index,
                    source_file=cand["extracted_path"], progress=None,
                )
                stats["extracted_evtx"] += 1
                stats["evtx_records"] += int(ev.get("parsed", 0))
                db.add_tool_run(
                    evidence_id, "evtx_parser", plugin="disk-extracted", status="ok",
                    row_count=int(ev.get("parsed", 0)),
                    summary=f"{cand['path']} -> {ev.get('parsed', 0)} records, errors={ev.get('errors', 0)}",
                )
            except Exception as exc:
                stats["warnings"].append(f"extracted EVTX parse failed: {truncate(str(exc), 160)}")
            db.conn.commit()

        # -------------------------------------------- content + registry
        for cand in candidates:
            if "extracted_path" not in cand:
                continue
            cat = cand["category"]
            abs_path = cand["abs_path"]
            if cat in {"registry_hive", "evtx"}:
                continue
            flags: list[str] = []
            raw_head = b""
            try:
                with open(abs_path, "rb") as fh:
                    raw_head = fh.read(2 * 1024 * 1024)
            except OSError:
                continue
            text = raw_head.decode("utf-8", "ignore")
            if not text.strip():
                text = raw_head.decode("utf-16le", "ignore")
            if cat == "webshell":
                if WEBSHELL_CONTENT_RE.search(text) or WEBSHELL_CONTENT_RE.search(raw_head.decode("latin-1", "ignore")):
                    flags.append("webshell_content")
                else:
                    flags.append("web_root_script")
            if cat in {"persistence", "suspicious_script", "webshell", "executable_suspicious", "archive_suspicious", "sensitive", "credential_material"}:
                for pat in match_patterns(text):
                    flags.append("pattern:" + pat.id)
            if cat == "persistence":
                lowp = cand["path"].lower()
                if "authorized_keys" in lowp and re.search(r"(?m)^\s*(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-\S+)\s+\S+", text):
                    flags.append("ssh_key_added")
                if ("cron" in lowp or "systemd" in lowp or "startup" in lowp) and re.search(r"(?i)(?:https?://|curl\s|wget\s|bash\s+-c|/dev/tcp/|powershell|base64\s+-d|nc\s+-e|python\s+-c|perl\s+-e)", text):
                    flags.append("suspicious_persistence_content")
            flags = list(dict.fromkeys(flags))
            if flags:
                db.conn.execute("UPDATE disk_files SET flags_json = ? WHERE id = ?", (json_dumps(flags), cand["file_id"]))
            if cat in {"webshell", "persistence", "suspicious_script", "executable_suspicious", "credential_material", "archive_suspicious", "sensitive"}:
                ioc_index.index_text(
                    text[:200_000],
                    evidence_id=evidence_id,
                    source=f"disk:{cat}",
                    ref_table="disk",
                    ref_id=cand["file_id"],
                    context=cand["path"][:280],
                    timestamp=cand["mtime"],
                )
                if cand["mtime"]:
                    db.add_timeline(
                        evidence_id=evidence_id, ts=cand["mtime"], source="disk", kind=cat,
                        summary=f"File ({cat}{', deleted' if cand['deleted'] else ''}): {cand['path']}" + (f" [{', '.join(flags[:3])}]" if flags else ""),
                        entity=cand["name"], ref_table="disk", ref_id=cand["file_id"],
                    )

        for cand in registry_files:
            htype = classify_hive(cand["name"], cand["name"])
            rstats = parse_registry_hive(
                db, evidence_id, cand["abs_path"],
                hive_name=cand["name"], hive_type=htype, hive_relpath=cand["extracted_path"],
            )
            stats["registry_hives"] += 1
            stats["registry_entries"] += int(rstats.get("entries", 0))
            if rstats.get("errors"):
                stats["warnings"].append(f"registry {cand['name']}: {truncate('; '.join(rstats['errors']), 200)}")
            db.add_tool_run(
                evidence_id, "regipy", plugin=htype, status="ok" if not rstats.get("errors") else "warning",
                row_count=int(rstats.get("entries", 0)),
                summary=f"hive={cand['path']} type={htype} entries={rstats.get('entries', 0)} errors={len(rstats.get('errors') or [])}",
            )
            if cand["mtime"]:
                db.add_timeline(
                    evidence_id=evidence_id, ts=cand["mtime"], source="disk", kind="registry_hive",
                    summary=f"Registry hive extracted: {cand['path']} ({rstats.get('entries', 0)} targeted values)",
                    entity=cand["name"], ref_table="disk", ref_id=cand["file_id"],
                )
        db.conn.commit()

        # Priority metadata for later tooling: remember highest-value extracted files.
        meta_path = disk_dir / "extraction_summary.json"
        meta_path.write_text(
            json.dumps(
                {
                    "filesystems": stats["filesystems"],
                    "extracted_files": [
                        {k: c.get(k) for k in ("file_id", "path", "category", "extracted_path", "size", "deleted", "sha256")}
                        for c in candidates if "extracted_path" in c
                    ],
                    "warnings": stats["warnings"],
                },
                indent=2,
                default=str,
            ) + "\n",
            encoding="utf-8",
        )
        return stats
    finally:
        if converted_raw is not None:
            if keep_cache:
                stats["ewf_cache_kept"] = str(converted_raw)
            else:
                try:
                    converted_raw.unlink(missing_ok=True)
                except OSError:
                    pass
