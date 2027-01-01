from __future__ import annotations

import json
import sqlite3

from dfir_agent import config as config_mod
from dfir_agent.config import Config, read_opencode_key


def _make_opencode_db(path, rows):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE credential (id TEXT, integration_id TEXT, label TEXT, value TEXT, active INTEGER, time_updated INTEGER)")
    for row in rows:
        conn.execute("INSERT INTO credential VALUES (?, ?, ?, ?, ?, ?)", row)
    conn.commit()
    conn.close()


def test_read_opencode_key(tmp_path):
    dbp = tmp_path / "opencode.db"
    _make_opencode_db(dbp, [
        ("c1", "opencode", "OpenCode", json.dumps({"type": "key", "key": "oc_sk_old"}), 1, 100),
        ("c2", "opencode", "OpenCode", json.dumps({"type": "key", "key": "oc_sk_new"}), 1, 200),
        ("c3", "other", "Other", json.dumps({"key": "wrong"}), 1, 300),
        ("c4", "opencode", "OpenCode", json.dumps({"key": "inactive"}), 0, 400),
    ])
    assert read_opencode_key(dbp) == "oc_sk_new"
    assert read_opencode_key(tmp_path / "missing.db") is None
    bad = tmp_path / "bad.db"
    bad.write_text("not sqlite")
    assert read_opencode_key(bad) is None


def test_config_key_precedence_and_redaction(tmp_path, monkeypatch):
    oc_db = tmp_path / "opencode.db"
    _make_opencode_db(oc_db, [("c1", "opencode", "OpenCode", json.dumps({"key": "oc_sk_store"}), 1, 100)])
    monkeypatch.setattr(config_mod, "OPENCODE_DB", oc_db)
    monkeypatch.setattr(config_mod, "USER_CONFIG", tmp_path / "nonexistent.json")
    for key in ("DFIR_API_KEY", "OPENCODE_API_KEY", "DFIR_MODEL", "DFIR_BASE_URL", "DFIR_CONFIG", "DFIR_HOME"):
        monkeypatch.delenv(key, raising=False)

    cfg = Config.load()
    assert cfg.api_key == "oc_sk_store" and cfg.api_key_source == "opencode_credential_store"
    assert cfg.model == "deepseek-v4.1-flash"
    assert cfg.base_url == "https://opencode.ai/inference/openai/v1"
    assert "oc_sk_store" not in json.dumps(cfg.redacted())
    assert cfg.redacted()["api_key_configured"] is True

    monkeypatch.setenv("OPENCODE_API_KEY", "oc_sk_env_oc")
    cfg = Config.load()
    assert cfg.api_key == "oc_sk_env_oc" and cfg.api_key_source == "env:OPENCODE_API_KEY"

    monkeypatch.setenv("DFIR_API_KEY", "oc_sk_env_dfir")
    cfg = Config.load(model="custom-model", max_steps=7, vol_profile="quick")
    assert cfg.api_key == "oc_sk_env_dfir" and cfg.api_key_source == "env:DFIR_API_KEY"
    assert cfg.model == "custom-model" and cfg.max_steps == 7 and cfg.vol_profile == "quick"
    assert "oc_sk_env_dfir" not in json.dumps(cfg.redacted())

    # JSON config file fallback
    monkeypatch.delenv("DFIR_API_KEY")
    monkeypatch.delenv("OPENCODE_API_KEY")
    monkeypatch.setattr(config_mod, "OPENCODE_DB", tmp_path / "missing.db")
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps({"api_key": "file-key", "model": "file-model", "max_steps": 9, "temperature": 0.0, "vol_profile": "bogus"}))
    monkeypatch.setenv("DFIR_CONFIG", str(cfg_file))
    cfg = Config.load()
    assert cfg.api_key == "file-key" and cfg.api_key_source == f"config:{cfg_file}"
    assert cfg.model == "file-model" and cfg.max_steps == 9
    assert cfg.vol_profile == "standard"  # invalid profile falls back safely
    assert "file-key" not in json.dumps(cfg.redacted())
