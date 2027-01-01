"""Shared helpers: timestamps, hashing, subprocess wrappers, formatting."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_timestamp(value: Any) -> str | None:
    """Normalise many timestamp shapes to UTC ISO-8601 (lexically sortable).

    Accepts datetime objects, epoch seconds (int/float/numeric string), ISO-8601
    and the "YYYY-MM-DD HH:MM:SS.ffffff+00:00" form emitted by python-evtx.
    Returns None for empty/zero/invalid values instead of raising.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    if isinstance(value, (int, float)):
        try:
            if value <= 0:
                return None
            return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat(
                timespec="microseconds"
            ).replace("+00:00", "Z")
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text or text.lower() in {"none", "null", "n/a", "0", "-", "0000-00-00 00:00:00"}:
        return None
    # Numeric epoch as string
    if re.fullmatch(r"\d{9,13}(\.\d+)?", text):
        try:
            num = float(text)
            if num > 1e12:  # milliseconds
                num /= 1000.0
            return parse_timestamp(num)
        except (ValueError, OverflowError, OSError):
            return None
    cleaned = text.replace(" UTC", "+00:00").replace("Z", "+00:00")
    # Python 3.10 fromisoformat does not accept trailing Z; normalised above.
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        for fmt in (
            "%Y-%m-%d %H:%M:%S.%f%z",
            "%Y-%m-%d %H:%M:%S%z",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
            "%Y/%m/%d %H:%M:%S",
            "%m/%d/%Y %H:%M:%S",
        ):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def sha256_file(path: str | os.PathLike[str], chunk_size: int = 4 * 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def human_size(num: float | int | None) -> str:
    if num is None:
        return "0 B"
    size = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size) < 1024.0 or unit == "TB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{size:.1f} TB"


def truncate(text: Any, limit: int = 200, suffix: str = "…") -> str:
    s = "" if text is None else str(text)
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) <= limit:
        return s
    return s[: max(0, limit - len(suffix))] + suffix


def slugify(text: str, fallback: str = "case") -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "-", (text or "").strip().lower()).strip("-")
    s = re.sub(r"-+", "-", s)
    return s[:60] or fallback


def safe_filename(name: str, fallback: str = "file") -> str:
    base = os.path.basename(name or "")
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    return base[:120] or fallback


def json_dumps(obj: Any, **kwargs: Any) -> str:
    kwargs.setdefault("ensure_ascii", False)
    kwargs.setdefault("default", str)
    return json.dumps(obj, **kwargs)


def json_loads(text: Any, default: Any = None) -> Any:
    if text is None or text == "":
        return default
    if isinstance(text, (dict, list)):
        return text
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


def run_command(
    cmd: list[str],
    *,
    timeout: int = 120,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
    stdout_path: str | None = None,
    max_output_bytes: int | None = 32 * 1024 * 1024,
) -> dict[str, Any]:
    """Run a subprocess without a shell. Never raises for non-zero/timeouts.

    Returns {"ok", "returncode", "stdout", "stderr", "timed_out", "error"}.
    ``stdout_path`` streams stdout directly to a file (used for icat exports).
    """
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    try:
        if stdout_path:
            with open(stdout_path, "wb") as out_fh:
                proc = subprocess.run(
                    cmd,
                    cwd=cwd,
                    env=full_env,
                    input=input_bytes,
                    stdout=out_fh,
                    stderr=subprocess.PIPE,
                    timeout=timeout,
                    check=False,
                )
            stderr = proc.stderr.decode("utf-8", "replace")
            return {
                "ok": proc.returncode == 0,
                "returncode": proc.returncode,
                "stdout": "",
                "stderr": stderr,
                "timed_out": False,
                "error": None if proc.returncode == 0 else truncate(stderr, 600),
            }
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=full_env,
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        stdout_b = proc.stdout or b""
        stderr_b = proc.stderr or b""
        truncated = False
        if max_output_bytes is not None and len(stdout_b) > max_output_bytes:
            stdout_b = stdout_b[:max_output_bytes]
            truncated = True
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": stdout_b.decode("utf-8", "replace"),
            "stderr": stderr_b.decode("utf-8", "replace"),
            "timed_out": False,
            "truncated": truncated,
            "error": None if proc.returncode == 0 else truncate(stderr_b.decode("utf-8", "replace"), 600),
        }
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or b""
        err = exc.stderr or b""
        return {
            "ok": False,
            "returncode": None,
            "stdout": out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out),
            "stderr": err.decode("utf-8", "replace") if isinstance(err, bytes) else str(err),
            "timed_out": True,
            "error": f"timed out after {timeout}s",
        }
    except FileNotFoundError as exc:
        return {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": str(exc),
            "timed_out": False,
            "error": f"executable not found: {cmd[0] if cmd else ''}",
        }
    except Exception as exc:  # pragma: no cover - defensive
        return {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": repr(exc),
            "timed_out": False,
            "error": str(exc),
        }


def find_executable(name: str, extra_dirs: Iterable[str | os.PathLike[str]] = ()) -> str | None:
    """Locate a CLI tool, preferring the current Python environment's bin dir."""
    candidates: list[Path] = []
    exe_path = Path(sys.executable)
    env_bin = exe_path.parent
    for d in extra_dirs:
        candidates.append(Path(d) / name)
    candidates.append(env_bin / name)
    candidates.append(Path.cwd() / ".venv" / "bin" / name)
    resolved_bin = exe_path.resolve().parent
    if resolved_bin != env_bin:
        candidates.append(resolved_bin / name)
    for cand in candidates:
        if cand.exists() and os.access(cand, os.X_OK):
            return str(cand)
    import shutil

    return shutil.which(name)


def ensure_dir(path: str | os.PathLike[str]) -> Path:
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    return p


def write_json(path: str | os.PathLike[str], data: Any) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False, default=str)
        fh.write("\n")
