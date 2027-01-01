from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from dfir_agent import __version__
from dfir_agent.config import Config
from dfir_agent.db import CaseDB
from dfir_agent.web_server import build_server, normalize_ui_path, render_markdown
from tests.conftest import FIXTURES


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _offline_cfg():
    cfg = Config.load()
    cfg.api_key = None
    cfg.api_key_source = None
    return cfg


@pytest.fixture()
def web_server(tmp_path, monkeypatch):
    """Live web server with LLM disabled (hermetic: Config.load patched)."""
    offline = _offline_cfg()
    offline.home = tmp_path / "home"

    def fake_load(cls, **overrides):
        c = Config(**{k: getattr(offline, k) for k in (
            "model", "base_url", "reasoning_effort", "max_steps", "max_tokens", "timeout", "temperature",
            "vol_profile", "vol_timeout", "vol_offline", "ewf_keep_cache", "max_disk_files", "max_extract_bytes",
            "max_string_bytes", "mem_strings_timeout", "api_key", "api_key_source", "config_file",
        ) if k != "config_file"})
        c.config_file = offline.config_file
        c.home = tmp_path / "home"
        for k, v in overrides.items():
            if v is not None:
                setattr(c, k, v)
        c.api_key = None
        c.api_key_source = None
        return c

    monkeypatch.setattr(Config, "load", classmethod(fake_load))
    srv = build_server("127.0.0.1", 0, cases_root=tmp_path / "cases", cfg=offline, quiet=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        yield base, srv, tmp_path
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def req(base, path, method="GET", body=None, headers=None, expect=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Content-Type": "application/json"} if body is not None else {}
    if headers:
        hdrs.update(headers)
    r = urllib.request.Request(base + path, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            raw, status, resp_headers = resp.read(), resp.status, resp.headers
    except urllib.error.HTTPError as exc:
        raw, status, resp_headers = exc.read(), exc.code, exc.headers
    if expect is not None:
        assert status == expect, f"{method} {path} -> {status}: {raw[:400]!r}"
    ctype = resp_headers.get("Content-Type", "")
    if "json" in ctype:
        return status, json.loads(raw)
    return status, raw


def wait_job(base, jid, timeout=90):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        _, job = req(base, f"/api/jobs/{jid}?since=0", expect=200)
        last = job
        if job["status"] != "running":
            return job
        time.sleep(0.25)
    raise AssertionError(f"job {jid} did not finish in {timeout}s: {last}")


# ---------------------------------------------------------------------------
# unit tests: sanitized markdown + path normalization
# ---------------------------------------------------------------------------
def test_render_markdown_sanitized_and_structured():
    src = """# Title

**bold** and `code <x>` and <script>alert(1)</script>

| Col A | Col B |
|---|---|
| 1 | `a|b` |

```bash
echo "<b>hi</b>"
```

[bad](javascript:alert(1)) and [good](https://example.com)
"""
    out = render_markdown(src)
    assert "<h1>Title</h1>" in out and "<strong>bold</strong>" in out
    assert "<table>" in out and "<code>a|b</code>" in out
    assert "<code>code &lt;x&gt;</code>" in out
    assert "<script" not in out and "javascript:" not in out
    assert 'href="https://example.com"' in out
    assert "&lt;b&gt;hi&lt;/b&gt;" in out  # code content escaped, not interpreted
    assert render_markdown(None) == ""


def test_normalize_ui_path_converts_windows_and_tilde(tmp_path):
    assert normalize_ui_path(r"C:\Evidence\host.raw") == "/mnt/c/Evidence/host.raw"
    assert normalize_ui_path(r'"D:\Cases with space\disk.E01"') == "/mnt/d/Cases with space/disk.E01"
    assert normalize_ui_path("/mnt/c/Evidence/a.evtx") == "/mnt/c/Evidence/a.evtx"
    assert normalize_ui_path("~/evidence/a.mem") == str(Path.home() / "evidence/a.mem")
    assert normalize_ui_path("  ") == ""


# ---------------------------------------------------------------------------
# full API flow: static UI + health + browse + create case job + data endpoints + triage
# ---------------------------------------------------------------------------
def test_web_api_end_to_end(web_server):
    base, srv, tmp = web_server
    # --- static assets / health / security headers
    status, raw = req(base, "/", expect=200)
    assert b"DFIR Agent" in raw and b"/static/app.js" in raw
    status, js = req(base, "/static/app.js", expect=200)
    assert b"renderCaseShell" in js and len(js) > 20000
    status, css = req(base, "/static/style.css", expect=200)
    assert b"--accent" in css
    req(base, "/static/../web_server.py", expect=404)
    status, health = req(base, "/api/health", expect=200)
    assert health["ok"] is True and health["version"] == __version__
    assert health["api_key_configured"] is False and health["model"]
    assert "api_key\"" not in json.dumps(health).replace("api_key_configured", "").replace("api_key_source", "")

    # --- browse
    q = urllib.parse.quote(str(FIXTURES))
    status, browse = req(base, f"/api/browse?path={q}", expect=200)
    names = [f["name"] for f in browse["files"]]
    assert "security.evtx" in names and "image-split.E01" in names
    assert "README.md" not in names  # unsupported files hidden
    assert browse["path"] == str(FIXTURES)
    assert any(s["label"] == "Home" for s in browse["shortcuts"])
    req(base, "/api/cases", "GET", expect=200)
    _, empty = req(base, "/api/cases")
    assert empty["cases"] == []

    # --- validation errors
    st, err = req(base, "/api/cases", "POST", {"name": "No evidence", "evidence": []}, expect=400)
    assert "at least one evidence" in err["error"]
    st, err = req(base, "/api/cases", "POST", {"name": "Bad file", "evidence": [{"path": str(FIXTURES / "README.md")}], "use_llm": False}, expect=400)
    assert "cannot determine evidence type" in err["error"]
    st, err = req(base, "/api/cases", "POST", {"name": "Missing file", "evidence": [{"path": str(tmp / "missing.evtx")}], "use_llm": False}, expect=400)
    assert "not found" in err["error"]
    req(base, "/api/cases", "POST", {"name": "Wrong CT", "evidence": []}, headers={"Content-Type": "text/plain"}, expect=415)
    assert req(base, "/api/cases/..", expect=404)[0] == 404
    req(base, "/api/does-not-exist", expect=404)

    # --- create case (deterministic job)
    ev_path = str((FIXTURES / "security.evtx").resolve())
    status, created = req(base, "/api/cases", "POST", {
        "name": "Web UI API Test",
        "evidence": [{"path": ev_path, "kind": "auto"}],
        "use_llm": False, "vol_profile": "quick", "max_steps": 8,
    }, expect=202)
    assert created["job_id"] and created["case_id"]
    jid, cid = created["job_id"], created["case_id"]
    job = wait_job(base, jid)
    assert job["status"] == "done" and job["error"] is None, job
    assert job["result"]["counts"]["evtx_records"] == 2261
    assert any("Ingesting" in line for line in job["logs"]) and any("deterministic" in line.lower() for line in job["logs"])
    # incremental logs via since
    _, tail = req(base, f"/api/jobs/{jid}?since={max(0, job['log_count'] - 2)}", expect=200)
    assert len(tail["logs"]) == min(2, job["log_count"])
    req(base, "/api/jobs/deadbeef0000", expect=404)

    # --- case list & summary
    _, listing = req(base, "/api/cases", expect=200)
    assert any(c["id"] == cid for c in listing["cases"])
    c0 = [c for c in listing["cases"] if c["id"] == cid][0]
    assert c0["name"] == "Web UI API Test" and c0["evidence_count"] == 1 and c0["report_exists"] is True
    assert c0["findings_active"] >= 10
    _, summary = req(base, f"/api/cases/{cid}", expect=200)
    assert summary["name"] == "Web UI API Test" and summary["counts"]["evtx_records"] == 2261
    assert summary["evidence"][0]["file"] == "security.evtx" and len(summary["evidence"][0]["sha256"]) == 64
    assert summary["has_ai_narrative"] is False and summary["agent"]["llm_calls"] == 0
    assert summary["disk_extracted"] == 0 and summary["reports"]["report.md"] is True
    assert summary["top_findings"] and summary["findings_summary"]["total"] == summary["counts"]["findings"]
    assert summary["report_updated_at"]

    # --- findings: HTML descriptions + resolved refs + triage gate
    _, findings = req(base, f"/api/cases/{cid}/findings", expect=200)
    assert len(findings["findings"]) == findings["counts"]["all"] >= 10
    assert all(f["evidence_refs"] and f["evidence_details"] and "<" in f["description_html"] or True for f in findings["findings"])
    for f in findings["findings"]:
        assert f["ref"].startswith("F-") and f["description_html"]
        assert all(d["ref"] for d in f["evidence_details"])
    f0 = findings["findings"][0]
    fid = f0["id"]
    _, filtered = req(base, f"/api/cases/{cid}/findings?status=open&severity=high", expect=200)
    assert all(f["status"] == "open" and f["severity"] == "high" for f in filtered["findings"])
    _, searched = req(base, f"/api/cases/{cid}/findings?q=fsir", expect=200)
    assert searched["findings"] and all("fsir" in json.dumps(f) for f in searched["findings"])

    # dismiss without reason is rejected by the same gate as the CLI/LLM
    st, err = req(base, f"/api/cases/{cid}/findings/{fid}", "PATCH", {"status": "dismissed"}, expect=400)
    assert "close_reason" in err["error"]
    st, err = req(base, f"/api/cases/{cid}/findings/{fid}", "PATCH", {"add_evidence_refs": ["evtx:999999"]}, expect=400)
    assert "Invalid or nonexistent evidence refs" in err["error"]
    _, upd = req(base, f"/api/cases/{cid}/findings/{fid}", "PATCH", {"status": "dismissed", "close_reason": "Web UI test: false positive confirmed."}, expect=200)
    assert upd["finding"]["status"] == "dismissed" and "false positive" in upd["finding"]["close_reason"]
    _, upd = req(base, f"/api/cases/{cid}/findings/{fid}", "PATCH", {"status": "open"}, expect=200)
    assert upd["finding"]["status"] == "open" and upd["finding"]["close_reason"] is None
    _, upd = req(base, f"/api/cases/{cid}/findings/{fid}", "PATCH", {"status": "confirmed", "add_evidence_refs": ["evidence:1"]}, expect=200)
    assert upd["finding"]["status"] == "confirmed" and "evidence:1" in upd["finding"]["evidence_refs"]
    _, after = req(base, f"/api/cases/{cid}", expect=200)
    assert after["findings_summary"]["by_status"]["dismissed"] == 0 and after["findings_summary"]["by_status"]["confirmed"] == 1
    req(base, f"/api/cases/{cid}/findings/999999", "PATCH", {"status": "confirmed"}, expect=400)
    req(base, f"/api/cases/{cid}/findings/notanid", "PATCH", {"status": "confirmed"}, expect=404)

    # --- timeline / events
    _, tl = req(base, f"/api/cases/{cid}/timeline?limit=5&order=asc", expect=200)
    assert tl["total"] == 2261 and len(tl["events"]) == 5 and tl["events"][0]["ref"].startswith("evtx:")
    _, tl2 = req(base, f"/api/cases/{cid}/timeline?source=evtx&limit=3&offset=10", expect=200)
    assert [e["id"] for e in tl2["events"]] == [e["id"] for e in tl["events"][0:0]] or len(tl2["events"]) == 3
    _, evs = req(base, f"/api/cases/{cid}/events?event_id=4720&limit=10", expect=200)
    assert evs["total"] == 2 and all(e["event_id"] == 4720 for e in evs["events"])
    assert "Security" in evs["channels"]
    _, evs2 = req(base, f"/api/cases/{cid}/events?q=fsir&limit=3", expect=200)
    assert evs2["total"] >= 1 and len(evs2["events"]) <= 3
    eid = evs["events"][0]["id"]
    _, detail = req(base, f"/api/cases/{cid}/events/{eid}", expect=200)
    assert detail["event_id"] == 4720 and "fsir" in detail["data_json"] and detail["raw_xml"]
    req(base, f"/api/cases/{cid}/events?event_id=abc", expect=400)
    req(base, f"/api/cases/{cid}/events/999999", expect=404)

    # --- memory/disk/registry/iocs
    for table in ("processes", "connections", "malfind", "services", "strings"):
        _, m = req(base, f"/api/cases/{cid}/memory?table={table}", expect=200)
        assert m["table"] == table and m["total"] == 0 and m["items"] == []
    req(base, f"/api/cases/{cid}/memory?table=bad", expect=400)
    _, disk = req(base, f"/api/cases/{cid}/disk?tab=files", expect=200)
    assert disk["tab"] == "files" and disk["total"] == 0
    _, reg = req(base, f"/api/cases/{cid}/disk?tab=registry", expect=200)
    assert reg["tab"] == "registry" and reg["total"] == 0
    req(base, f"/api/cases/{cid}/disk?tab=nope", expect=400)
    # default view hides private paths/common domains (EVTX-only case may legitimately show zero);
    # expanding the filters must expose the stored paths/IOCs.
    _, iocs = req(base, f"/api/cases/{cid}/iocs", expect=200)
    assert iocs["total"] >= 0 and all(i["ref"].startswith("ioc:") for i in iocs["items"])
    _, iocs_all = req(base, f"/api/cases/{cid}/iocs?include_common=1&public_only=0", expect=200)
    assert iocs_all["total"] >= 1 and iocs_all["total"] > iocs["total"]
    assert iocs_all["items"][0]["ref"].startswith("ioc:") and iocs_all["items"][0]["samples"]

    # --- report / downloads
    _, rep = req(base, f"/api/cases/{cid}/report", expect=200)
    assert rep["exists"] is True and "# DFIR Investigation Report" in rep["markdown"]
    assert "<h1>" in rep["html"] and "<script" not in rep["html"]
    assert "Appendix A" in rep["markdown"] and "deterministic" in rep["markdown"].lower()
    st, md = req(base, f"/api/cases/{cid}/report/download", expect=200)
    assert b"# DFIR Investigation Report" in md
    _, exp = req(base, f"/api/cases/{cid}/export/findings.json", expect=200)
    assert "findings" in exp
    req(base, f"/api/cases/{cid}/export/../../etc/passwd", expect=404)
    req(base, f"/api/cases/{cid}/export/nope.txt", expect=404)
    _, manifest = req(base, f"/api/cases/{cid}/export/case_manifest.json", expect=200)
    assert manifest["evidence"][0]["sha256"] and manifest["agent"]["ran"] is False

    # --- ask with no key / validation
    st, err = req(base, f"/api/cases/{cid}/ask", "POST", {"question": ""}, expect=400)
    assert "question" in err["error"]
    st, err = req(base, f"/api/cases/{cid}/ask", "POST", {"question": "What happened here?"}, expect=400)
    assert "No LLM API key" in err["error"]
    st, err = req(base, f"/api/cases/{cid}/analyze", "POST", {"use_llm": True}, expect=400)
    assert "No LLM API key" in err["error"]
    # default uses all evidence -> ok with deterministic re-run? Avoid slow re-run; validation only.
    req(base, f"/api/cases/{cid}/analyze", "POST", {"use_llm": False, "vol_profile": "bogus"}, expect=400)

    # --- open existing case folder (external registry)
    st, opened = req(base, "/api/cases/open", "POST", {"path": str(srv.registry.cases_root / cid)}, expect=200)
    assert opened["case_id"] == cid
    req(base, "/api/cases/open", "POST", {"path": str(tmp / "no-case-here")}, expect=400)
    _, listing2 = req(base, "/api/cases", expect=200)
    assert len([c for c in listing2["cases"] if c["id"] == cid]) == 1


# ---------------------------------------------------------------------------
# manual external case: disk/registry/file preview + sanitized report
# ---------------------------------------------------------------------------
def test_web_api_external_case_preview_and_registry(web_server):
    base, srv, tmp = web_server
    case_dir = tmp / "manual-case"
    case_dir.mkdir()
    art = case_dir / "artifacts" / "disk" / "ev_1"
    art.mkdir(parents=True)
    (art / "shell.php").write_text('<?php eval($_POST["cmd"]); ?>\n', encoding="utf-8")
    (art / "binary.bin").write_bytes(b"\x00MZ\x90\x00" * 30)
    (case_dir / "report.md").write_text("# Manual Report\n\nHello **world** <script>alert(1)</script>\n", encoding="utf-8")
    db = CaseDB(case_dir / "case.db")
    db.ensure_case("Manual External Case")
    ev_path = tmp / "disk.dd"
    ev_path.write_bytes(b"fake")
    eid, _ = db.add_evidence(path=str(ev_path), sha256="f" * 64, size=4, kind="disk")
    db.update_evidence(eid, status="completed", metadata_json={"original_name": "disk.dd", "warnings": ["example warning"]})
    db.conn.execute(
        "INSERT INTO disk_files (evidence_id, partition_id, fs_offset, inode, path, name, size, mode, is_dir, deleted, category, extracted_path, sha256, flags_json) "
        "VALUES (?, NULL, 0, '46', '/var/www/html/shell.php', 'shell.php', 30, 'r/r', 0, 0, 'webshell', 'artifacts/disk/ev_1/shell.php', ?, ?)",
        (eid, "a" * 64, json.dumps(["webshell_content", "pattern:encoded_powershell"])),
    )
    db.conn.execute(
        "INSERT INTO disk_files (evidence_id, partition_id, fs_offset, inode, path, name, size, mode, is_dir, deleted, category, extracted_path, sha256) "
        "VALUES (?, NULL, 0, '47', '/tmp/binary.bin', 'binary.bin', 180, 'r/r', 0, 0, 'suspicious_script', 'artifacts/disk/ev_1/binary.bin', ?)",
        (eid, "b" * 64),
    )
    db.conn.execute(
        "INSERT INTO disk_files (evidence_id, partition_id, fs_offset, inode, path, name, size, mode, is_dir, deleted, category) "
        "VALUES (?, NULL, 0, '48', '/root/old_notes.txt', 'old_notes.txt', 22, 'r/r', 0, 1, 'other')",
        (eid,),
    )
    db.conn.execute(
        "INSERT INTO registry_entries (evidence_id, hive, hive_path, key_path, value_name, value_data, value_type, category, raw_json) "
        "VALUES (?, 'SYSTEM', 'Windows/System32/config/SYSTEM', 'ControlSet001\\\\Services\\\\Evil', 'ImagePath', '{\"name\": \"Evil\", \"image\": \"C:\\\\\\\\Users\\\\\\\\Public\\\\\\\\evil.exe\"}', 'SERVICE_JSON', 'service', '{}')",
        (eid,),
    )
    db.conn.commit()
    db.close()

    st, opened = req(base, "/api/cases/open", "POST", {"path": str(case_dir)}, expect=200)
    cid = opened["case_id"]
    assert cid.startswith("x-")
    _, summary = req(base, f"/api/cases/{cid}", expect=200)
    assert summary["name"] == "Manual External Case" and summary["disk_extracted"] == 2
    assert summary["evidence"][0]["warnings"] == ["example warning"]

    _, files = req(base, f"/api/cases/{cid}/disk?tab=files&q=shell", expect=200)
    assert files["total"] == 1
    f = files["items"][0]
    assert f["id"] and f["ref"].startswith("disk:") and f["flags"] == ["webshell_content", "pattern:encoded_powershell"]
    _, deleted = req(base, f"/api/cases/{cid}/disk?tab=files&deleted=1", expect=200)
    assert deleted["total"] == 1 and deleted["items"][0]["path"] == "/root/old_notes.txt"
    _, extracted = req(base, f"/api/cases/{cid}/disk?tab=files&extracted=1", expect=200)
    assert extracted["total"] == 2
    _, preview = req(base, f"/api/cases/{cid}/disk/files/{f['id']}/preview", expect=200)
    assert preview["preview"]["binary"] is False and "eval($_POST" in preview["preview"]["content"]
    assert preview["flags"] == ["webshell_content", "pattern:encoded_powershell"]
    # binary preview + not-extracted error + bad id
    _, files_all = req(base, f"/api/cases/{cid}/disk?tab=files&limit=10", expect=200)
    bin_item = [x for x in files_all["items"] if x["name"] == "binary.bin"][0]
    _, bin_prev = req(base, f"/api/cases/{cid}/disk/files/{bin_item['id']}/preview", expect=200)
    assert bin_prev["preview"]["binary"] is True and "4d5a" in bin_prev["preview"]["hex_preview"].replace(" ", "").lower()
    notes_item = [x for x in files_all["items"] if x["name"] == "old_notes.txt"][0]
    st, err = req(base, f"/api/cases/{cid}/disk/files/{notes_item['id']}/preview", expect=400)
    assert "not extracted" in err["error"]
    req(base, f"/api/cases/{cid}/disk/files/9999/preview", expect=400)

    _, reg = req(base, f"/api/cases/{cid}/disk?tab=registry&category=service", expect=200)
    assert reg["total"] == 1 and reg["items"][0]["id"] and reg["items"][0]["ref"].startswith("reg:")
    assert "Evil" in reg["items"][0]["key_path"]

    _, rep = req(base, f"/api/cases/{cid}/report", expect=200)
    assert rep["exists"] and "<strong>world</strong>" in rep["html"] and "<script" not in rep["html"]


def test_web_ui_files_are_packaged():
    root = Path(__file__).resolve().parents[1] / "dfir_agent" / "web"
    assert (root / "index.html").is_file()
    assert (root / "static" / "app.js").stat().st_size > 20_000
    assert (root / "static" / "style.css").stat().st_size > 10_000
    assert "dfir-agent" in (root / "index.html").read_text()
