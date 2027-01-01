"""Targeted Windows Registry hive parsing for extracted hives.

Uses regipy to read keys/values and extract high-value forensic categories:
autostart keys, Winlogon/AppInit, services, LSA/Session Manager, USBSTOR,
Defender exclusions and UserAssist execution history. It is intentionally
targeted (not a full hive dump) so disk images remain fast to process.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..db import CaseDB
from ..utils import parse_timestamp, truncate, utc_now

RUN_PATHS = [
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Microsoft\Windows\CurrentVersion\Run",
    r"Microsoft\Windows\CurrentVersion\RunOnce",
    r"Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
]

WINLOGON_PATHS = [
    r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"Microsoft\Windows NT\CurrentVersion\Winlogon",
]
APPINIT_PATHS = [
    r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
    r"Microsoft\Windows NT\CurrentVersion\Windows",
]
ACTIVE_SETUP_PATHS = [
    r"Software\Microsoft\Active Setup\Installed Components",
    r"Microsoft\Active Setup\Installed Components",
]
TYPED_PATHS = [
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
]
DEFENDER_EXCLUSION_PATHS = [
    r"Microsoft\Windows Defender\Exclusions\Paths",
    r"Microsoft\Windows Defender\Exclusions\Extensions",
    r"Microsoft\Windows Defender\Exclusions\Processes",
    r"Microsoft\Windows Defender\Exclusions\TemporaryPaths",
]
DEFENDER_RTP_PATHS = [
    r"Microsoft\Windows Defender\Real-Time Protection",
]


def classify_hive(path: str | Path, original_name: str | None = None) -> str:
    name = (original_name or Path(path).name).lower()
    # Extracted files are named "<inode>_<basename>"; test suffix too.
    for suffix, hive_type in (
        ("ntuser.dat", "ntuser"),
        ("usrclass.dat", "usrclass"),
        ("amcache.hve", "amcache"),
        ("system", "system"),
        ("software", "software"),
        ("sam", "sam"),
        ("security", "security"),
        ("default", "default"),
    ):
        if name == suffix or name.endswith("_" + suffix) or name.endswith(suffix) and len(name) <= len(suffix) + 6:
            return hive_type
    return "unknown"


def _value_to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        if len(value) <= 128:
            return "hex:" + value.hex()
        return f"hex({len(value)} bytes):" + value[:64].hex() + "…"
    if isinstance(value, (list, tuple)):
        parts = [_value_to_text(v) for v in value]
        if all(isinstance(v, (str, bytes)) for v in value):
            return "\n".join(p for p in parts if p)
        return json.dumps(parts, ensure_ascii=False)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, default=str)
    text = str(value)
    return text


def _key_last_write(key: Any) -> str | None:
    try:
        ts = key.header.last_modified
        if ts is None:
            return None
        # regipy exposes a Windows FILETIME integer
        if isinstance(ts, int):
            # 100ns intervals since 1601-01-01
            epoch = (ts - 116444736000000000) / 10_000_000
            if epoch > 0:
                from datetime import datetime, timezone
                return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        return parse_timestamp(ts)
    except Exception:
        return None


def _iter_subkeys(key: Any) -> list[Any]:
    try:
        return list(key.iter_subkeys())
    except Exception:
        return []



def _get_key(hive: Any, path: str) -> Any:
    """Fetch a key by path, tolerating registry case differences ('Services' vs 'services')."""
    try:
        return hive.get_key(path)
    except Exception:
        pass
    parts = [part for part in path.replace("/", "\\").split("\\") if part]
    cur = getattr(hive, "root", None)
    if cur is None:
        raise KeyError(path)
    for idx, part in enumerate(parts):
        if idx == 0 and (getattr(cur, "name", "") or "").lower() == part.lower():
            continue
        nxt = None
        for sub in _iter_subkeys(cur):
            if (getattr(sub, "name", "") or "").lower() == part.lower():
                nxt = sub
                break
        if nxt is None:
            raise KeyError(path)
        cur = nxt
    return cur


def _extract_key(
    hive: Any,
    path: str,
    category: str,
    *,
    want_values: set[str] | None = None,
    skip_values: set[str] | None = None,
    hive_name: str | None = None,
    hive_path: str | None = None,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        key = _get_key(hive, path)
    except Exception:
        return out
    if key is None:
        return out
    lw = _key_last_write(key)
    skip_lower = {v.lower() for v in (skip_values or set())}
    want_lower = {v.lower() for v in want_values} if want_values else None
    try:
        values = list(key.iter_values())
    except Exception:
        values = []
    for val in values:
        try:
            name = val.name or "(Default)"
            if want_lower is not None and name.lower() not in want_lower:
                continue
            if name.lower() in skip_lower:
                continue
            value_text = _value_to_text(val.value)
            if not value_text and category == "defender_exclusion":
                value_text = name
            if not value_text:
                continue
            entry = {
                "hive": hive_name,
                "hive_path": hive_path,
                "key_path": path,
                "value_name": name,
                "value_data": truncate(value_text, 4000),
                "value_type": val.value_type,
                "category": category,
                "raw": {"last_write": lw, "value_name": name, "value_type": val.value_type},
            }
            # For Run keys, only keep actual autorun entries.
            if category == "run_key":
                if name.lower() in {"(default)", "mrulist", "mru"}:  # MRU noise
                    continue
            out.append(entry)
        except Exception:
            continue
    return out


def parse_registry_hive(
    db: CaseDB,
    evidence_id: int,
    hive_file: str | Path,
    *,
    hive_name: str | None = None,
    hive_type: str | None = None,
    hive_relpath: str | None = None,
) -> dict[str, Any]:
    """Extract targeted keys from one registry hive into registry_entries."""
    stats: dict[str, Any] = {"hive": hive_name, "hive_type": None, "entries": 0, "errors": []}
    try:
        from regipy.registry import RegistryHive
    except Exception as exc:
        stats["errors"].append(f"regipy unavailable: {exc}")
        return stats
    htype = hive_type if hive_type and hive_type != "unknown" else classify_hive(hive_file, hive_name)
    stats["hive_type"] = htype
    try:
        try:
            hive = RegistryHive(str(hive_file), hive_type=None if htype in {"unknown"} else htype)
        except Exception:
            hive = RegistryHive(str(hive_file))
    except Exception as exc:
        stats["errors"].append(f"failed to open hive as {htype}: {type(exc).__name__}: {exc}")
        return stats

    entries: list[dict[str, Any]] = []
    h_name = hive_name or Path(hive_file).name
    for path in RUN_PATHS:
        entries.extend(_extract_key(hive, path, "run_key", hive_name=h_name, hive_path=hive_relpath))
    for path in WINLOGON_PATHS:
        entries.extend(
            _extract_key(
                hive, path, "winlogon", want_values={"Userinit", "Shell", "Taskman", "AppSetup", "VmApplet", "AutoAdminLogon", "DefaultUserName"},
                hive_name=h_name, hive_path=hive_relpath,
            )
        )
    for path in APPINIT_PATHS:
        entries.extend(
            _extract_key(hive, path, "appinit", want_values={"AppInit_DLLs", "LoadAppInit_DLLs", "AppInit_DLLs (Wow64)"},
                         hive_name=h_name, hive_path=hive_relpath)
        )
    for path in ACTIVE_SETUP_PATHS:
        try:
            key = _get_key(hive, path)
            for sub in _iter_subkeys(key):
                for e in _extract_key(hive, f"{path}\\{sub.name}", "active_setup", want_values={"StubPath"}, hive_name=h_name, hive_path=hive_relpath):
                    entries.append(e)
        except Exception:
            continue
    for path in TYPED_PATHS:
        entries.extend(_extract_key(hive, path, "typed_path", skip_values={"(Default)", "MRUList"}, hive_name=h_name, hive_path=hive_relpath))
    if htype == "software":
        for path in DEFENDER_EXCLUSION_PATHS:
            entries.extend(_extract_key(hive, path, "defender_exclusion", hive_name=h_name, hive_path=hive_relpath))
        for path in DEFENDER_RTP_PATHS:
            entries.extend(_extract_key(hive, path, "defender_config", hive_name=h_name, hive_path=hive_relpath))

    if htype == "system":
        # Determine the active control set.
        control_set = "ControlSet001"
        try:
            sel = _get_key(hive, r"Select")
            cur = sel.get_value("Current")
            if isinstance(cur, int) and 0 < cur < 10:
                control_set = f"ControlSet00{cur}"
        except Exception:
            pass
        stats["control_set"] = control_set
        for e in _extract_key(
            hive, rf"{control_set}\Control\Lsa", "lsa",
            want_values={"Security Packages", "Authentication Packages", "Notification Packages", "LsaCfgFlags"},
            hive_name=h_name, hive_path=hive_relpath,
        ):
            entries.append(e)
        entries.extend(
            _extract_key(hive, rf"{control_set}\Control\Session Manager", "session_manager",
                         want_values={"BootExecute", "PendingFileRenameOperations", "SetupExecute", "SfcDisable"},
                         hive_name=h_name, hive_path=hive_relpath)
        )
        # Services
        svc_root = rf"{control_set}\Services"
        try:
            root = _get_key(hive, svc_root)
            for sub in _iter_subkeys(root):
                try:
                    vals = {v.name: v.value for v in sub.iter_values() if v.name}
                except Exception:
                    continue
                image = _value_to_text(vals.get("ImagePath") or vals.get("ServiceDll") or "")
                if not image and not vals.get("Start") and not vals.get("Type"):
                    continue
                service_type = vals.get("Type")
                try:
                    type_num = int(service_type) if service_type is not None else None
                except (TypeError, ValueError):
                    type_num = None
                svc_obj = {
                    "name": sub.name,
                    "image": image,
                    "start": vals.get("Start"),
                    "type": type_num,
                    "object": _value_to_text(vals.get("ObjectName") or ""),
                    "service_dll": _value_to_text(vals.get("ServiceDll") or ""),
                }
                entries.append(
                    {
                        "hive": h_name,
                        "hive_path": hive_relpath,
                        "key_path": f"{svc_root}\\{sub.name}",
                        "value_name": "ImagePath",
                        "value_data": truncate(json.dumps(svc_obj, ensure_ascii=False), 2000),
                        "value_type": "SERVICE_JSON",
                        "category": "service",
                        "raw": {"last_write": _key_last_write(sub), **svc_obj},
                    }
                )
        except Exception as exc:
            stats["errors"].append(f"services: {exc}")
        # USBSTOR enumeration (2 levels)
        usb_root = rf"{control_set}\Enum\USBSTOR"
        count = 0
        try:
            root = _get_key(hive, usb_root)
            for dev in _iter_subkeys(root):
                for inst in _iter_subkeys(dev):
                    if count >= 400:
                        break
                    vals = {v.name: _value_to_text(v.value) for v in inst.iter_values() if v.name}
                    entries.append(
                        {
                            "hive": h_name,
                            "hive_path": hive_relpath,
                            "key_path": f"{usb_root}\\{dev.name}\\{inst.name}",
                            "value_name": inst.name,
                            "value_data": truncate(json.dumps(vals, ensure_ascii=False), 1500),
                            "value_type": "USB_JSON",
                            "category": "usb",
                            "raw": {"last_write": _key_last_write(inst)},
                        }
                    )
                    count += 1
        except Exception:
            pass

    # UserAssist execution history (NTUSER / UsrClass)
    if htype in {"ntuser", "usrclass", "unknown"}:
        try:
            from regipy.plugins.ntuser.user_assist import UserAssistPlugin
            plugin = UserAssistPlugin(hive)
            plugin.run()
            raw_entries = getattr(plugin, "entries", None)
            if isinstance(raw_entries, dict):
                iterable = list(raw_entries.values())
            elif isinstance(raw_entries, list):
                iterable = raw_entries
            else:
                iterable = []
            for item in iterable[:2000]:
                if not isinstance(item, dict):
                    continue
                name = item.get("name") or item.get("value") or "?"
                ts = parse_timestamp(item.get("timestamp"))
                payload = {
                    "name": name,
                    "run_counter": item.get("run_counter"),
                    "focus_count": item.get("focus_count"),
                    "total_focus_time_ms": item.get("total_focus_time_ms"),
                    "timestamp": ts,
                }
                entries.append(
                    {
                        "hive": h_name,
                        "hive_path": hive_relpath,
                        "key_path": r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist",
                        "value_name": str(name),
                        "value_data": truncate(json.dumps(payload, ensure_ascii=False), 1500),
                        "value_type": "USERASSIST_JSON",
                        "category": "userassist",
                        "raw": payload,
                    }
                )
        except Exception as exc:
            stats["errors"].append(f"userassist: {type(exc).__name__}: {truncate(str(exc), 120)}")

    inserted = 0
    for e in entries:
        cur = db.conn.execute(
            "INSERT INTO registry_entries (evidence_id, hive, hive_path, key_path, value_name, value_data, value_type, category, raw_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                evidence_id, e.get("hive"), e.get("hive_path"), truncate(e.get("key_path"), 500),
                truncate(e.get("value_name"), 400), e.get("value_data"), e.get("value_type"),
                e.get("category"), json.dumps(e.get("raw") or {}, ensure_ascii=False, default=str),
            ),
        )
        inserted += 1
        if e.get("category") == "userassist":
            ts = parse_timestamp((e.get("raw") or {}).get("timestamp"))
            if ts:
                db.add_timeline(
                    evidence_id=evidence_id, ts=ts, source="registry", kind="userassist",
                    summary=f"UserAssist execution: {truncate(e.get('value_name'), 200)}",
                    entity="userassist", ref_table="reg", ref_id=int(cur.lastrowid),
                )
    stats["entries"] = inserted
    return stats
