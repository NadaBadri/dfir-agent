from __future__ import annotations

import json
import shutil

from dfir_agent import cli
from dfir_agent.db import CaseDB
from tests.conftest import FIXTURES, make_ext4_image, write_fake_memory


def test_cli_end_to_end_no_llm(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("dfir_agent.parsers.disk_parser.find_executable", lambda name: shutil.which(name))
    monkeypatch.setenv("DFIR_VOL_TIMEOUT", "15")
    monkeypatch.setenv("DFIR_API_KEY", "sk-should-not-be-used-or-leaked")
    root = tmp_path / "root"
    disk = make_ext4_image(root, tmp_path, with_evtx=True, with_hives=False, deleted=True)
    mem = write_fake_memory(tmp_path / "host.mem")
    case_dir = tmp_path / "case-cli"
    rc = cli.main([
        "analyze", str(FIXTURES / "security.evtx"), str(disk), str(mem),
        "--case-dir", str(case_dir), "--case", "CLI E2E Case", "--no-llm", "--vol-profile", "quick", "--quiet",
    ])
    assert rc == 0
    captured = capsys.readouterr()
    assert "Report         :" in captured.out and "Findings       :" in captured.out
    assert "sk-should-not-be-used-or-leaked" not in captured.out + captured.err

    db = CaseDB(case_dir / "case.db")
    assert db.get_case()["name"] == "CLI E2E Case"
    evs = db.list_evidence()
    assert [e["kind"] for e in evs] == ["evtx", "disk", "memory"]
    assert evs[0]["status"] == "completed"
    assert evs[1]["status"] in {"completed", "completed_with_warnings"}
    assert evs[2]["status"] == "completed_with_warnings"
    # Duplicate EVTX extracted from the disk image was skipped because direct evidence exists.
    assert db.conn.execute("SELECT COUNT(*) FROM evtx_records").fetchone()[0] == 2261
    disk_meta = evs[1]["metadata_json"]["stats"]
    assert disk_meta["duplicate_evtx_skipped"] == 1
    rules = {f["rule_id"] for f in db.list_findings()}
    assert {"disk_webshell", "suspicious:linux_reverse_shell", "suspicious:credential_dumping", "suspicious:encoded_powershell", "evtx_account_change"} <= rules
    # Same IOC 185.220.101.1 occurs in disk extraction and memory strings -> cross-source finding
    assert "ioc_cross_source" in rules
    cross = [f for f in db.list_findings() if f["rule_id"] == "ioc_cross_source"]
    assert any("185.220.101.1" in f["title"] for f in cross)
    # All findings cite real rows
    for f in db.list_findings():
        valid, invalid = db.validate_refs(f["evidence_refs_json"])
        assert invalid == [] and set(valid) == set(f["evidence_refs_json"])
    db.close()

    report = (case_dir / "report.md").read_text()
    assert "# DFIR Investigation Report — CLI E2E Case" in report
    assert "## Executive Summary" in report and "deterministic mode" in report.lower()
    assert "Appendix A — Validated Findings Register" in report
    assert "185.220.101.1" in report
    for fname in ("report.md", "findings.json", "iocs.json", "timeline.csv", "case_manifest.json"):
        assert (case_dir / fname).exists()
    manifest = json.loads((case_dir / "case_manifest.json").read_text())
    assert len(manifest["evidence"]) == 3
    assert all(len(e["sha256"]) == 64 for e in manifest["evidence"])
    assert manifest["agent"]["ran"] is False
    for fname in ("report.md", "findings.json", "iocs.json", "timeline.csv", "case_manifest.json"):
        assert "sk-should-not-be-used-or-leaked" not in (case_dir / fname).read_text()

    # status --json via CLI
    rc = cli.main(["status", str(case_dir), "--json"])
    assert rc == 0
    status_out = capsys.readouterr().out
    status = json.loads(status_out[status_out.index("{"):])
    assert status["counts"]["evidence"] == 3 and status["counts"]["evtx_records"] == 2261
    assert status["agent"]["llm_calls"] == 0
    assert status["reports"]["report.md"] is True

    # report regeneration via CLI
    rc = cli.main(["report", str(case_dir), "--deterministic"])
    assert rc == 0
    assert "Report written" in capsys.readouterr().out
    assert (case_dir / "report.md").stat().st_size > 1000


def test_cli_ask_requires_existing_case(tmp_path, capsys):
    rc = cli.main(["ask", str(tmp_path / "missing-case"), "what happened?"])
    assert rc == 2
    assert "case database not found" in capsys.readouterr().err
    rc = cli.main(["analyze", str(tmp_path / "nope.evtx"), "--case-dir", str(tmp_path / "case-empty"), "--no-llm"])
    # Missing evidence path is reported and no LLM is attempted; a (empty) deterministic report is still created.
    assert rc == 0
    out = capsys.readouterr()
    assert "file not found" in out.err


def test_cli_doctor_and_tools_and_version(capsys):
    rc = cli.main(["doctor", "--json"])
    checks = json.loads(capsys.readouterr().out)
    assert rc in (0, 1)
    assert checks["modules"]["python-evtx"] is True and checks["modules"]["lxml"] is True
    assert "api_key_source" in checks
    rc = cli.main(["tools", "--json"])
    assert rc == 0
    schemas = json.loads(capsys.readouterr().out)
    names = {s["function"]["name"] for s in schemas}
    assert "search_evtx" in names and "add_finding" in names and "run_volatility_plugin" in names
