"""Evidence intake: classification, hashing and chain-of-custody records."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Callable

from .db import CaseDB
from .utils import human_size, sha256_file, utc_now

EWF_MAGIC = b"EVF\x09\x0d\x0a\xff\x00"
EVTX_MAGIC = b"ElfFile\x00"

EXT_MAP = {
    ".evtx": ("evtx", None),
    ".mem": ("memory", "raw"),
    ".vmem": ("memory", "vmware"),
    ".dmp": ("memory", "dump"),
    ".lime": ("memory", "lime"),
    ".pmem": ("memory", "raw"),
    ".raw": ("memory", "raw"),
    ".dd": ("disk", "raw"),
    ".img": ("disk", "raw"),
    ".dsk": ("disk", "raw"),
    ".vhd": ("disk", "vhd"),
    ".vhdx": ("disk", "vhdx"),
    ".vmdk": ("disk", "vmdk"),
    ".qcow2": ("disk", "qcow2"),
    ".e01": ("disk", "ewf"),
    ".ex01": ("disk", "ewf"),
    ".s01": ("disk", "ewf"),
    ".l01": ("disk", "ewf"),
}
SIDECAR_EWF_EXTS = {".e02", ".e03", ".e04", ".e05", ".e06", ".e07", ".e08", ".e09", ".e10", ".ex02", ".s02"}


def classify_file(path: str | os.PathLike[str], kind_override: str | None = None) -> tuple[str, str | None, str]:
    """Return (kind, subtype, reason). Raises ValueError for unsupported files."""
    p = Path(path)
    override = (kind_override or "auto").strip().lower()
    if override not in {"auto", "evtx", "memory", "disk"}:
        raise ValueError(f"invalid evidence kind '{kind_override}' (use auto|evtx|memory|disk)")
    ext = p.suffix.lower()
    if ext in SIDECAR_EWF_EXTS:
        raise ValueError(f"{p.name} looks like a secondary EWF segment; pass the .E01/.Ex01 file instead")
    try:
        with open(p, "rb") as fh:
            head = fh.read(16)
    except OSError:
        head = b""
    if override != "auto":
        subtype = "ewf" if (override == "disk" and (ext in {".e01", ".ex01", ".s01", ".l01"} or head.startswith(EWF_MAGIC))) else None
        if override == "memory":
            subtype = "raw"
        if override == "disk":
            subtype = subtype or ("raw" if ext in {".raw", ".dd", ".img", ".dsk", ".001"} else EXT_MAP.get(ext, (None, None))[1] or "raw")
        return override, subtype, f"CLI override --kind {override}"
    if head.startswith(EVTX_MAGIC):
        return "evtx", None, "EVTX magic header (ElfFile)"
    if head.startswith(EWF_MAGIC) or ext in {".e01", ".ex01", ".s01", ".l01"}:
        return "disk", "ewf", "EWF/E01 header or extension"
    if ext in EXT_MAP:
        kind, subtype = EXT_MAP[ext]
        return kind, subtype, f"extension {ext}"
    # Unknown extension: require explicit override rather than guessing.
    raise ValueError(
        f"cannot determine evidence type for {p.name!r} (extension {ext or 'none'}); "
        "pass --kind evtx|memory|disk (for .raw disk images use --kind disk)"
    )


def expand_evidence_paths(paths: list[str]) -> list[Path]:
    """Expand directories (top-level files, ignoring hidden/sidecar/log files)."""
    out: list[Path] = []
    seen: set[str] = set()
    for raw in paths:
        p = Path(raw).expanduser()
        if p.is_dir():
            for child in sorted(p.iterdir()):
                if child.is_file() and not child.name.startswith(".") and child.suffix.lower() not in SIDECAR_EWF_EXTS:
                    key = str(child.resolve())
                    if key not in seen:
                        seen.add(key)
                        out.append(child)
        else:
            key = str(p.resolve()) if p.exists() else str(p)
            if key not in seen:
                seen.add(key)
                out.append(p)
    return out


def ingest_evidence(
    db: CaseDB,
    paths: list[str | os.PathLike[str]],
    *,
    kind_override: str | None = None,
    kind_overrides: dict[str, str] | None = None,
    log: Callable[[str], None] | None = None,
) -> list[dict[str, Any]]:
    """Hash and register evidence files. Returns per-path results.

    ``kind_override`` forces one kind for every file; ``kind_overrides`` maps
    individual path strings (resolved or as supplied) to auto|evtx|memory|disk.
    """
    results: list[dict[str, Any]] = []
    overrides = kind_overrides or {}
    for raw in paths:
        p = Path(raw).expanduser()
        entry: dict[str, Any] = {"path": str(p), "status": "error", "error": None, "evidence_id": None, "created": False}
        if not p.exists():
            entry["error"] = "file not found"
            results.append(entry)
            continue
        if not p.is_file():
            entry["error"] = "not a regular file"
            results.append(entry)
            continue
        per_file_override = overrides.get(str(p.resolve())) or overrides.get(str(p))
        try:
            kind, subtype, reason = classify_file(p, per_file_override or kind_override)
        except ValueError as exc:
            entry["error"] = str(exc)
            results.append(entry)
            continue
        try:
            if log:
                log(f"Ingesting {p.name} ({kind}{'/' + subtype if subtype else ''}) — hashing {human_size(p.stat().st_size)} …")
            digest = sha256_file(p)
            size = p.stat().st_size
            st = p.stat()
            metadata = {
                "original_name": p.name,
                "extension": p.suffix.lower(),
                "size_bytes": size,
                "mtime": utc_now_from_epoch(st.st_mtime),
                "magic_hex": _magic_hex(p),
                "classification_reason": reason,
                "evidence_sha256": digest,
                "read_only": True,
            }
            evidence_id, created = db.add_evidence(
                path=str(p.resolve()), sha256=digest, size=size, kind=kind, subtype=subtype, metadata=metadata
            )
            entry.update({"status": "ingested" if created else "existing", "evidence_id": evidence_id, "created": created, "kind": kind, "subtype": subtype, "sha256": digest})
            if log:
                log(f"  → evidence #{evidence_id} ({'new' if created else 'already registered'}) sha256={digest[:16]}…")
        except OSError as exc:
            entry["error"] = f"read error: {exc}"
        results.append(entry)
    return results


def utc_now_from_epoch(epoch: float) -> str:
    from datetime import datetime, timezone

    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _magic_hex(path: Path) -> str:
    try:
        with open(path, "rb") as fh:
            return fh.read(16).hex()
    except OSError:
        return ""
