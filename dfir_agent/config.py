"""Configuration and API-key discovery.

The key is resolved at runtime and never written to case output or logs:

1. ``DFIR_API_KEY``
2. ``OPENCODE_API_KEY``
3. The active OpenCode credential (``~/.local/share/opencode/opencode.db``,
   table ``credential``, integration ``opencode``) — this is the key already
   used by ``opencode models`` for ``opencode/deepseek-v4.1-flash``.
4. ``~/.config/dfir-agent/config.json`` -> ``api_key`` (or ``llm_api_key``)

Provider defaults target DeepSeek V4.1 Flash on OpenCode's OpenAI-compatible
inference gateway. Any OpenAI-compatible endpoint can be used with
``DFIR_BASE_URL`` / ``DFIR_MODEL``.
"""
from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_BASE_URL = "https://opencode.ai/inference/openai/v1"
DEFAULT_MODEL = "deepseek-v4.1-flash"
DEFAULT_REASONING_EFFORT = "high"
OPENCODE_DB = Path.home() / ".local/share/opencode/opencode.db"
USER_CONFIG = Path.home() / ".config/dfir-agent/config.json"


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def read_opencode_key(db_path: Path | None = None) -> str | None:
    """Read the active OpenCode API key without modifying or locking the DB."""
    path = db_path or OPENCODE_DB
    if not path.exists():
        return None
    try:
        uri = f"file:{path}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        try:
            row = conn.execute(
                "SELECT value FROM credential WHERE integration_id = 'opencode' "
                "AND active = 1 ORDER BY time_updated DESC LIMIT 1"
            ).fetchone()
        finally:
            conn.close()
        if not row:
            return None
        value = json.loads(row[0])
        if isinstance(value, dict):
            key = value.get("key") or value.get("api_key")
            if isinstance(key, str) and key.strip():
                return key.strip()
    except (sqlite3.Error, ValueError, OSError):
        return None
    return None


@dataclass
class Config:
    home: Path = field(default_factory=lambda: Path(os.environ.get("DFIR_HOME", str(Path.home() / ".dfir-agent"))))
    model: str = field(default_factory=lambda: os.environ.get("DFIR_MODEL", DEFAULT_MODEL))
    base_url: str = field(default_factory=lambda: os.environ.get("DFIR_BASE_URL", DEFAULT_BASE_URL))
    reasoning_effort: str | None = field(
        default_factory=lambda: os.environ.get("DFIR_REASONING_EFFORT", DEFAULT_REASONING_EFFORT) or None
    )
    max_steps: int = field(default_factory=lambda: _env_int("DFIR_MAX_STEPS", 32))
    max_tokens: int = field(default_factory=lambda: _env_int("DFIR_MAX_TOKENS", 8000))
    timeout: int = field(default_factory=lambda: _env_int("DFIR_TIMEOUT", 300))
    temperature: float = field(default_factory=lambda: float(os.environ.get("DFIR_LLM_TEMPERATURE", "0.1")))
    vol_profile: str = field(default_factory=lambda: os.environ.get("DFIR_VOL_PROFILE", "standard"))
    vol_timeout: int = field(default_factory=lambda: _env_int("DFIR_VOL_TIMEOUT", 240))
    vol_offline: bool = field(default_factory=lambda: _env_bool("DFIR_VOL_OFFLINE", False))
    ewf_keep_cache: bool = field(default_factory=lambda: _env_bool("DFIR_EWF_KEEP_CACHE", False))
    max_disk_files: int = field(default_factory=lambda: _env_int("DFIR_MAX_DISK_FILES", 250000))
    max_extract_bytes: int = field(default_factory=lambda: _env_int("DFIR_MAX_EXTRACT_BYTES", 512 * 1024 * 1024))
    max_string_bytes: int = field(default_factory=lambda: _env_int("DFIR_MAX_STRING_BYTES", 0))
    mem_strings_timeout: int = field(default_factory=lambda: _env_int("DFIR_MEM_STRINGS_TIMEOUT", 240))
    api_key: str | None = field(default=None, repr=False)
    api_key_source: str | None = None
    config_file: Path | None = None

    @classmethod
    def load(cls, **overrides: Any) -> "Config":
        cfg = cls()
        # Optional JSON config file
        cfg_file = Path(os.environ.get("DFIR_CONFIG", str(USER_CONFIG)))
        file_data: dict[str, Any] = {}
        if cfg_file.exists():
            try:
                file_data = json.loads(cfg_file.read_text(encoding="utf-8"))
                if isinstance(file_data, dict):
                    cfg.config_file = cfg_file
            except (OSError, ValueError):
                file_data = {}
        mapping = {
            "model": "model",
            "base_url": "base_url",
            "reasoning_effort": "reasoning_effort",
            "max_steps": "max_steps",
            "max_tokens": "max_tokens",
            "timeout": "timeout",
            "temperature": "temperature",
            "vol_profile": "vol_profile",
            "vol_timeout": "vol_timeout",
            "vol_offline": "vol_offline",
            "ewf_keep_cache": "ewf_keep_cache",
            "max_disk_files": "max_disk_files",
            "max_extract_bytes": "max_extract_bytes",
            "max_string_bytes": "max_string_bytes",
            "mem_strings_timeout": "mem_strings_timeout",
        }
        for key, attr in mapping.items():
            if key in file_data and file_data[key] is not None and os.environ.get(f"DFIR_{key.upper()}") is None:
                setattr(cfg, attr, file_data[key])
        for key, val in overrides.items():
            if val is not None:
                setattr(cfg, key, val)
        if cfg.home and not isinstance(cfg.home, Path):
            cfg.home = Path(cfg.home)
        if isinstance(cfg.reasoning_effort, str):
            cfg.reasoning_effort = cfg.reasoning_effort.strip() or None
        if cfg.vol_profile not in {"quick", "standard", "full"}:
            cfg.vol_profile = "standard"

        # Key resolution
        env_key = os.environ.get("DFIR_API_KEY", "").strip()
        if env_key:
            cfg.api_key, cfg.api_key_source = env_key, "env:DFIR_API_KEY"
        elif os.environ.get("OPENCODE_API_KEY", "").strip():
            cfg.api_key = os.environ["OPENCODE_API_KEY"].strip()
            cfg.api_key_source = "env:OPENCODE_API_KEY"
        else:
            file_key = (file_data.get("api_key") or file_data.get("llm_api_key") or "").strip() if isinstance(file_data, dict) else ""
            if file_key:
                cfg.api_key, cfg.api_key_source = file_key, f"config:{cfg_file}"
            else:
                oc_key = read_opencode_key()
                if oc_key:
                    cfg.api_key, cfg.api_key_source = oc_key, "opencode_credential_store"
        return cfg

    def redacted(self) -> dict[str, Any]:
        data = {
            "home": str(self.home),
            "model": self.model,
            "base_url": self.base_url,
            "reasoning_effort": self.reasoning_effort,
            "max_steps": self.max_steps,
            "max_tokens": self.max_tokens,
            "timeout": self.timeout,
            "temperature": self.temperature,
            "vol_profile": self.vol_profile,
            "vol_timeout": self.vol_timeout,
            "vol_offline": self.vol_offline,
            "ewf_keep_cache": self.ewf_keep_cache,
            "max_disk_files": self.max_disk_files,
            "max_extract_bytes": self.max_extract_bytes,
            "max_string_bytes": self.max_string_bytes,
            "api_key_configured": bool(self.api_key),
            "api_key_source": self.api_key_source,
        }
        return data
