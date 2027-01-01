from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from dfir_agent import agent as agent_mod
from dfir_agent.analysis.detections import run_all_detections
from dfir_agent.analysis.ioc import IOCIndex
from dfir_agent.agent import _run_loop, _missing_sections, ask_question, run_agent
from dfir_agent.config import Config
from dfir_agent.db import CaseDB
from dfir_agent.pipeline import create_or_open_case, detect
from dfir_agent.prompts import SYSTEM_PROMPT, build_triage_brief
from dfir_agent.report import assemble_and_write_report, write_case_exports
from dfir_agent.tools import CaseContext, ToolRegistry
from dfir_agent.utils import utc_now

FULL_REPORT = """# DFIR Investigation Report — Test Case

## Executive Summary
Summary text.

## Scope, Evidence & Reliability
Evidence text.

## Attack Narrative & Timeline
Narrative text.

## Key Findings
- [F-1] finding.

## MITRE ATT&CK Mapping
| Technique | Name |
|---|---|

## Recommendations
Do things.

## Evidence Gaps & Limitations
Gaps text.
"""


def _make_case(tmp_path: Path):
    case_dir = tmp_path / "case"
    db, paths = create_or_open_case(case_dir, name="Test Case")
    ev_path = tmp_path / "sample.evtx"
    ev_path.write_bytes(b"ElfFile\x00synthetic")
    ev_id, _ = db.add_evidence(path=str(ev_path), sha256="a" * 64, size=ev_path.stat().st_size, kind="evtx")
    db.update_evidence(ev_id, status="completed", metadata_json={"original_name": "sample.evtx", "stats": {"parsed": 3}})
    idx = IOCIndex(db)

    def add_event(event_id, ts, data, user=None):
        cur = db.conn.execute(
            "INSERT INTO evtx_records (evidence_id, source_file, timestamp, channel, event_id, computer, user_name, record_id, level, provider, summary, data_json, raw_xml, created_at) "
            "VALUES (?, 'sample.evtx', ?, 'Security', ?, 'HOST1', ?, '1', '0', 'Test', ?, ?, '<Event/>', ?)",
            (ev_id, ts, event_id, user, f"Event {event_id}: {json.dumps(data)[:140]}", json.dumps(data), utc_now()),
        )
        rid = int(cur.lastrowid)
        db.add_timeline(evidence_id=ev_id, ts=ts, source="evtx", kind="event", summary=f"Event {event_id}", entity=f"Security:{event_id}", ref_table="evtx", ref_id=rid)
        idx.index_text(" ".join(str(v) for v in data.values()), evidence_id=ev_id, source="evtx:Security", ref_table="evtx", ref_id=rid, timestamp=ts)
        return rid

    base = "2024-06-01T10:0{}:00.000000Z"
    ids = {}
    for i, user in enumerate(["u1", "u2", "u3", "u4", "u5"]):
        ids[f"fail{i}"] = add_event(4625, base.format(i), {"TargetUserName": user, "IpAddress": "93.184.216.34", "LogonType": "3"}, user)
    ids["rdp"] = add_event(4624, base.format(9), {"TargetUserName": "bob", "IpAddress": "45.33.32.156", "LogonType": "10", "TargetLogonId": "0xabc"}, "bob")
    add_event(4672, "2024-06-01T10:09:01.000000Z", {"SubjectUserName": "bob", "SubjectLogonId": "0xabc"}, "bob")
    ids["ps"] = add_event(4688, "2024-06-01T10:10:00.000000Z", {"NewProcessName": "C:\\Windows\\System32\\powershell.exe", "CommandLine": "powershell.exe -NoP -W hidden -EncodedCommand SQBFAFgA", "SubjectUserName": "bob"}, "bob")
    # Artifacts + disk file + extraction + extracted text
    art = paths["artifacts"] / "disk" / f"ev_{ev_id}"
    art.mkdir(parents=True, exist_ok=True)
    script = art / "46_shell.php"
    script.write_text('<?php eval($_POST["cmd"]); ?>\n', encoding="utf-8")
    bin_file = art / "47_bin"
    bin_file.write_bytes(b"\x00\x01\x02\x03MZ\x90\x00" * 10)
    db.conn.execute(
        "INSERT INTO disk_files (evidence_id, partition_id, fs_offset, inode, path, name, size, mode, category, extracted_path) VALUES (?, NULL, 0, '46', '/var/www/html/shell.php', 'shell.php', 30, 'r/r', 'webshell', ?)",
        (ev_id, str(script.relative_to(case_dir))),
    )
    db.conn.execute(
        "INSERT INTO disk_files (evidence_id, partition_id, fs_offset, inode, path, name, size, mode, category, extracted_path) VALUES (?, NULL, 0, '47', '/tmp/bin', 'bin', 80, 'r/r', 'other', ?)",
        (ev_id, str(bin_file.relative_to(case_dir))),
    )
    db.conn.commit()
    detect(db)
    return db, paths, ids, script, bin_file


def _ctx(db, paths) -> tuple[CaseContext, ToolRegistry]:
    cfg = Config.load(api_key="sk-test-secret-key", model="deepseek-v4.1-flash")
    cfg.api_key = "sk-test-secret-key"
    ctx = CaseContext(case_dir=paths["root"], db=db, cfg=cfg, paths=paths)
    return ctx, ToolRegistry(ctx)


def test_tools_read_paths_and_overview(tmp_path):
    db, paths, ids, script, _bin = _make_case(tmp_path)
    ctx, tools = _ctx(db, paths)
    names = {s["function"]["name"] for s in tools.schemas}
    assert {"case_overview", "search_evtx", "query_sql", "lookup_entity", "add_finding", "update_finding", "run_volatility_plugin", "read_extracted_file"} <= names

    out = tools.execute("case_overview", {})
    assert "error" not in out["payload"]
    ov = out["payload"]["result"]
    assert ov["case"]["name"] == "Test Case" and ov["evidence"][0]["file"] == "sample.evtx"
    assert ov["evtx"]["records"] == 8 and ov["findings"]

    res = tools.execute("search_evtx", {"event_id": 4688})["payload"]["result"]
    assert res["total_matching"] == 1 and res["records"][0]["data"]["NewProcessName"].endswith("powershell.exe")
    assert res["records"][0]["ref"] == f"evtx:{ids['ps']}"
    res = tools.execute("search_evtx", {"query": "EncodedCommand", "limit": 5})["payload"]["result"]
    assert res["total_matching"] >= 1
    ev = tools.execute("get_evtx_event", {"id": ids["rdp"]})["payload"]["result"]
    assert ev["data"]["TargetUserName"] == "bob" and ev["raw_xml"] == "<Event/>"

    # read-only SQL
    q = tools.execute("query_sql", {"sql": "SELECT event_id, COUNT(*) AS c FROM evtx_records GROUP BY event_id ORDER BY event_id"})["payload"]
    assert "error" not in q and q["result"]["row_count"] >= 4
    assert [4624, 1] in q["result"]["rows"] and [4625, 5] in q["result"]["rows"]
    # Forbidden keywords inside string literals are data, not SQL statements.
    lit = tools.execute("query_sql", {"sql": "SELECT COUNT(*) FROM evtx_records WHERE data_json LIKE '%update%' OR data_json LIKE '%delete%' OR data_json LIKE '%create%'"})["payload"]
    assert "error" not in lit, lit
    for bad in (
        "DELETE FROM findings",
        "UPDATE findings SET status='dismissed'",
        "SELECT 1; DROP TABLE findings",
        "PRAGMA table_info(findings)",
        "WITH x AS (SELECT 1) INSERT INTO findings(id) VALUES (1)",
        "ATTACH DATABASE '/tmp/x.db' AS x",
    ):
        payload = tools.execute("query_sql", {"sql": bad})["payload"]
        assert "error" in payload, bad
    assert db.conn.execute("SELECT COUNT(*) FROM findings WHERE status='dismissed'").fetchone()[0] == 0

    piv = tools.execute("lookup_entity", {"value": "93.184.216.34"})["payload"]["result"]
    assert piv["evtx_records"]["total"] == 5 and piv["iocs"]["total"] >= 1
    assert tools.execute("get_iocs", {"type": "ipv4"})["payload"]["result"]["total"] >= 2
    tl = tools.execute("search_timeline", {"source": "evtx", "limit": 4})["payload"]["result"]
    assert tl["returned"] == 4 and tl["events"][0]["ref"].startswith("evtx:")
    procs = tools.execute("search_memory_processes", {"limit": 5})["payload"]["result"]
    assert procs["processes"] == []
    conns = tools.execute("list_memory_connections", {})["payload"]["result"]
    assert conns["connections"] == []
    malf = tools.execute("list_malfind", {})["payload"]["result"]
    assert malf["hits"] == []

    files = tools.execute("search_disk_files", {"category": "webshell"})["payload"]["result"]
    assert files["total_matching"] == 1 and files["files"][0]["path"] == "/var/www/html/shell.php"
    read = tools.execute("read_extracted_file", {"disk_file_id": files["files"][0]["ref"].split(":")[1]})["payload"]["result"]
    assert read["binary"] is False and "eval($_POST" in read["content"]
    read2 = tools.execute("read_extracted_file", {"path": str(script.relative_to(paths["root"]))})["payload"]["result"]
    assert "eval" in read2["content"]
    binrow = tools.execute("search_disk_files", {"name": "bin"})["payload"]["result"]["files"][0]
    binary = tools.execute("read_extracted_file", {"path": binrow["ref"]})["payload"]["result"]
    assert binary["binary"] is True and "4d 5a" in binary["hex_preview"].lower()
    assert "error" in tools.execute("read_extracted_file", {"path": "../../etc/passwd"})["payload"]
    assert "error" in tools.execute("read_extracted_file", {"path": "/etc/passwd"})["payload"]
    db.close()


def test_tools_finding_gate_add_update_and_dismiss(tmp_path):
    db, paths, ids, _script, _bin = _make_case(tmp_path)
    _ctx_obj, tools = _ctx(db, paths)
    # invalid refs rejected with no DB mutation
    before = db.table_count("findings")
    out = tools.execute("add_finding", {"title": "Phantom finding", "description": "This should never be stored because the reference is fake.", "severity": "high", "confidence": "high", "evidence_refs": ["evtx:999999", "bogus:1"]})["payload"]
    assert "error" in out and "Invalid or nonexistent evidence refs" in out["error"]
    assert db.table_count("findings") == before
    assert "error" in tools.execute("add_finding", {"title": "Short", "description": "short", "severity": "high", "confidence": "high", "evidence_refs": [f"evtx:{ids['ps']}"]})["payload"]
    assert "error" in tools.execute("add_finding", {"title": "No refs at all", "description": "Long enough description but without any evidence refs.", "severity": "high", "confidence": "high", "evidence_refs": []})["payload"]
    assert "error" in tools.execute("add_finding", {"title": "Bad severity", "description": "Long enough description here for validation.", "severity": "catastrophic", "confidence": "high", "evidence_refs": [f"evtx:{ids['ps']}"]})["payload"]

    created = tools.execute("add_finding", {
        "title": "Encoded PowerShell launched by bob",
        "description": "A hidden encoded PowerShell command was executed after an external RDP logon, consistent with hands-on-keyboard activity.",
        "severity": "high", "confidence": "medium", "category": "execution",
        "evidence_refs": [f"evtx:{ids['ps']}", f"evtx:{ids['rdp']}"], "mitre": ["T1059.001", "T1021.001"],
        "recommendation": "Isolate host and decode the payload.",
    })["payload"]
    assert "error" not in created, created
    fid = created["result"]["finding_id"]
    row = db.get_finding(fid)
    assert row["source"] == "agent" and row["status"] == "open" and row["severity"] == "high"
    assert row["evidence_refs_json"] == [f"evtx:{ids['ps']}", f"evtx:{ids['rdp']}"]
    assert row["mitre_json"] == ["T1059.001", "T1021.001"]

    # invalid MITRE rejected
    bad = tools.execute("add_finding", {"title": "Invalid technique mapping", "description": "Long enough description for this synthetic test.", "severity": "low", "confidence": "low", "evidence_refs": [f"evtx:{ids['ps']}"], "mitre": ["not-a-technique"]})["payload"]
    assert "error" in bad

    # update with add refs
    upd = tools.execute("update_finding", {"finding": f"F-{fid}", "status": "confirmed", "confidence": "high", "add_evidence_refs": [f"evtx:{ids['rdp']}"], "severity": "critical"})["payload"]
    assert "error" not in upd, upd
    row = db.get_finding(fid)
    assert row["status"] == "confirmed" and row["severity"] == "critical" and row["confidence"] == "high"
    assert row["evidence_refs_json"] == [f"evtx:{ids['ps']}", f"evtx:{ids['rdp']}"]  # deduped

    # add bad ref rejected, existing fields preserved
    bad_update = tools.execute("update_finding", {"finding": fid, "add_evidence_refs": ["evtx:424242"]})["payload"]
    assert "error" in bad_update and len(db.get_finding(fid)["evidence_refs_json"]) == 2

    # dismissal requires reason
    no_reason = tools.execute("update_finding", {"finding": fid, "status": "dismissed"})["payload"]
    assert "error" in no_reason and "close_reason" in no_reason["error"]
    ok = tools.execute("update_finding", {"finding": fid, "status": "dismissed", "close_reason": "Benign admin script confirmed with the user."})["payload"]
    assert "error" not in ok
    row = db.get_finding(fid)
    assert row["status"] == "dismissed" and "Benign admin" in row["close_reason"]
    listed = tools.execute("get_findings", {"status": "dismissed"})["payload"]["result"]["findings"]
    assert any(f["ref"] == f"F-{fid}" for f in listed)
    assert "error" in tools.execute("update_finding", {"finding": 99999, "status": "confirmed"})["payload"]
    db.close()


def test_volatility_tool_guards(tmp_path):
    db, paths, _ids, _script, _bin = _make_case(tmp_path)
    _ctx_obj, tools = _ctx(db, paths)
    assert "error" in tools.execute("run_volatility_plugin", {"plugin": "windows.hashdump.Hashdump; rm -rf /"})["payload"]
    assert "allowlist" in tools.execute("run_volatility_plugin", {"plugin": "evil.Plugin"})["payload"]["error"]
    assert "No memory image" in tools.execute("run_volatility_plugin", {"plugin": "windows.pslist.PsList"})["payload"]["error"]
    db.close()


# ---------------------------------------------------------------------------
# Agent loop + report tests
# ---------------------------------------------------------------------------
class FakeLLM:
    def __init__(self, turns):
        self.turns = list(turns)
        self.calls = []

    def chat(self, messages, *, tools=None, tool_choice=None, max_tokens=None, temperature=None, reasoning_effort=None):
        self.calls.append({"messages": json.loads(json.dumps(messages)), "tools": tools, "tool_choice": tool_choice})
        if not self.turns:
            return {"role": "assistant", "content": "fallback", "tool_calls": [], "finish_reason": "stop", "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2, "cost": 0.0}}
        turn = self.turns.pop(0)
        if callable(turn):
            turn = turn(tools, messages)
        return {"role": "assistant", "reasoning_content": turn.get("reasoning_content"), "content": turn.get("content"), "tool_calls": turn.get("tool_calls", []), "finish_reason": turn.get("finish_reason", "stop"), "model": "fake-model", "usage": turn.get("usage", {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120, "cost": 0.001})}


def _tool_turn(name, args, call_id="call_1"):
    return {"content": None, "reasoning_content": "thinking", "tool_calls": [{"id": call_id, "type": "function", "function": {"name": name, "arguments": json.dumps(args) if not isinstance(args, str) else args}}], "finish_reason": "tool_calls"}


def test_agent_loop_tool_call_then_final_report(tmp_path):
    db, paths, ids, _script, _bin = _make_case(tmp_path)
    ctx, tools = _ctx(db, paths)
    llm = FakeLLM([
        _tool_turn("search_evtx", {"event_id": 4688}),
        _tool_turn("add_finding", {"title": "Agent-discovered encoded PowerShell", "description": "The agent verified the encoded PowerShell event and tied it to the external logon.", "severity": "high", "confidence": "high", "evidence_refs": [f"evtx:{ids['ps']}", f"evtx:{ids['rdp']}"], "mitre": ["T1059.001"]}, call_id="call_2"),
        {"content": FULL_REPORT, "finish_reason": "stop", "usage": {"prompt_tokens": 500, "completion_tokens": 200, "total_tokens": 700, "cost": 0.002}},
    ])
    messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": build_triage_brief(db)}]
    result = _run_loop(db=db, cfg=Config(api_key="x", max_steps=6), registry=tools, llm=llm, messages=messages, log=lambda _m: None, max_steps=6)
    assert result["error"] is None and result["steps"] == 3 and result["final_text"].startswith("# DFIR")
    assert result["usage"]["tool_calls"] == 2 and result["usage"]["llm_calls"] == 3
    assert result["usage"]["prompt_tokens"] == 700 and result["usage"]["completion_tokens"] == 240
    assert abs(result["usage"]["cost"] - 0.004) < 1e-9 and result["usage"]["cost_known"] is True
    # Tool result messages were appended for each tool call and schema was passed to the model.
    tool_msgs = [m for m in messages if m["role"] == "tool"]
    assert len(tool_msgs) == 2 and all(m["content"].startswith("{") for m in tool_msgs)
    assert llm.calls[0]["tools"] and any(t["function"]["name"] == "add_finding" for t in llm.calls[0]["tools"])
    # Agent-added finding exists
    agent_findings = [f for f in db.list_findings() if f["source"] == "agent"]
    assert len(agent_findings) == 1 and agent_findings[0]["title"] == "Agent-discovered encoded PowerShell"
    # Steps recorded
    steps = db.conn.execute("SELECT kind, tool_name, prompt_tokens, completion_tokens FROM agent_steps ORDER BY id").fetchall()
    assert [s["kind"] for s in steps] == ["llm", "tool", "llm", "tool", "llm"]
    assert steps[1]["tool_name"] == "search_evtx" and steps[3]["tool_name"] == "add_finding"
    db.close()


def test_agent_loop_invalid_tool_json_recovers_and_forced_final(tmp_path):
    db, paths, _ids, _script, _bin = _make_case(tmp_path)
    _ctx_obj, tools = _ctx(db, paths)
    # invalid JSON arguments -> error tool message, then final answer
    llm = FakeLLM([_tool_turn("search_evtx", "{not valid json"), {"content": FULL_REPORT, "finish_reason": "stop"}])
    res = _run_loop(db=db, cfg=Config(api_key="x", max_steps=4), registry=tools, llm=llm, messages=[{"role": "user", "content": "go"}], log=lambda _m: None, max_steps=4)
    assert res["error"] is None and res["final_text"] == FULL_REPORT.strip()
    tool_msg = [m for m in res["messages"] if m["role"] == "tool"][0]
    assert "not valid JSON" in tool_msg["content"]

    # Model keeps calling tools until step budget; forced final call has tools=None.
    def always_tool(tools_arg, _messages):
        assert tools_arg is not None
        return _tool_turn("case_overview", {}, call_id="loop")

    forced = lambda tools_arg, _messages: {"content": FULL_REPORT, "finish_reason": "stop"} if tools_arg is None else _tool_turn("case_overview", {}, call_id="loop")
    llm2 = FakeLLM([always_tool, always_tool, forced])
    res2 = _run_loop(db=db, cfg=Config(api_key="x", max_steps=2), registry=tools, llm=llm2, messages=[{"role": "user", "content": "go"}], log=lambda _m: None, max_steps=2)
    assert res2["final_text"] == FULL_REPORT.strip() and res2["steps"] == 2
    assert llm2.calls[-1]["tools"] is None
    assert db.conn.execute("SELECT COUNT(*) FROM agent_steps WHERE kind = 'llm_forced_final'").fetchone()[0] == 1
    db.close()


def test_run_agent_persists_report_transcript_and_missing_sections(tmp_path, monkeypatch):
    db, paths, _ids, _script, _bin = _make_case(tmp_path)
    short_report = "# DFIR Investigation Report — Test Case\n\n## Executive Summary\nOnly a summary.\n\n## Key Findings\n- F-1\n"
    fake = FakeLLM([{"content": short_report, "finish_reason": "stop", "usage": {"prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200, "cost": 0.0123}}])
    monkeypatch.setattr(agent_mod, "LLMClient", lambda cfg: fake)
    cfg = Config.load(api_key="sk-secret-key-value", model="deepseek-v4.1-flash")
    cfg.api_key = "sk-secret-key-value"
    result = run_agent(db, cfg, paths, log=lambda _m: None)
    assert result["ran"] is True and result["error"] is None
    assert result["steps"] == 1 and result["usage"]["total_tokens"] == 1200
    assert set(result["missing_sections"]) == {"Scope, Evidence & Reliability", "Attack Narrative & Timeline", "MITRE ATT&CK Mapping", "Recommendations", "Evidence Gaps & Limitations"}
    assert (paths["root"] / "agent_report.md").read_text().startswith("# DFIR Investigation Report")
    assert (paths["logs"] / "agent_transcript.json").exists()
    assert db.get_case()["agent_report"].startswith("# DFIR") and db.get_case()["status"] == "analyzed"
    # Report assembly fills missing sections and appends validated register/appendices
    report_paths = assemble_and_write_report(db, paths, cfg, agent_result=result)
    write_case_exports(db, paths, cfg, agent_result=result)
    report = report_paths["report"].read_text()
    assert "## Scope, Evidence & Reliability (generated)" in report
    assert "## Evidence Gaps & Limitations (generated)" in report
    assert "# Appendix A — Validated Findings Register" in report
    assert "# Appendix B — Indicators of Compromise" in report
    assert "# Appendix C — Evidence, Coverage & Parser Diagnostics" in report
    assert "# Appendix D — Methodology & Limitations" in report
    assert "sk-secret-key-value" not in report
    manifest = json.loads((paths["root"] / "case_manifest.json").read_text())
    assert manifest["agent"]["steps"] == 1 and manifest["agent"]["usage"]["total_tokens"] == 1200
    assert manifest["outputs"]["report.md"]["sha256"] and "sk-secret-key-value" not in json.dumps(manifest)
    transcript = (paths["logs"] / "agent_transcript.json").read_text()
    assert "sk-secret-key-value" not in transcript and "Only a summary." in transcript
    assert (paths["root"] / "findings.json").exists() and (paths["root"] / "iocs.json").exists() and (paths["root"] / "timeline.csv").exists()

    # ask_question uses the same loop, returns answer, and does not overwrite agent_report
    fake2 = FakeLLM([{"content": "The suspicious event is **evtx:%d** (encoded PowerShell)." % _ids["ps"], "finish_reason": "stop"}])
    monkeypatch.setattr(agent_mod, "LLMClient", lambda cfg: fake2)
    ans = ask_question(db, cfg, paths, "Which event shows encoded PowerShell?", log=lambda _m: None)
    assert ans["ran"] is True and "encoded PowerShell" in ans["answer"]
    assert Path(ans["transcript_path"]).exists()
    db.close()


def test_run_agent_without_key_falls_back(tmp_path):
    db, paths, _ids, _script, _bin = _make_case(tmp_path)
    cfg = Config.load()
    cfg.api_key = None
    result = run_agent(db, cfg, paths, log=lambda _m: None)
    assert result["ran"] is False and "No LLM API key" in result["error"]
    assert db.get_case()["status"] != "analyzed"
    # Deterministic report still works
    report_paths = assemble_and_write_report(db, paths, cfg, agent_result=result)
    report = report_paths["report"].read_text()
    assert "# DFIR Investigation Report — Test Case" in report
    assert "## Executive Summary" in report and "deterministic" in report.lower()
    assert (paths["logs"] / "agent_transcript.json").exists() is False
    db.close()


def test_deterministic_report_and_exports(tmp_path):
    db, paths, _ids, _script, _bin = _make_case(tmp_path)
    cfg = Config.load(api_key="sk-do-not-leak-me")
    cfg.api_key = "sk-do-not-leak-me"
    result = {"ran": False, "error": "LLM disabled for test"}
    # Even if a previous AI narrative is saved on the case, explicit deterministic assembly must not use it.
    db.update_case(agent_report="# STALE AI NARRATIVE\n\n## Executive Summary\nOld AI text that must be discarded.")
    report_paths = assemble_and_write_report(db, paths, cfg, agent_result=result)
    exports = write_case_exports(db, paths, cfg, agent_result=result)
    report = report_paths["report"].read_text()
    for heading in ("## Executive Summary", "## Scope, Evidence & Reliability", "## Attack Narrative & Timeline", "## Key Findings", "## MITRE ATT&CK Mapping", "## Recommendations", "## Evidence Gaps & Limitations"):
        assert heading in report
    assert "## Key Findings" in report and "### [F-" in report
    assert "Appendix A" in report and "Appendix B" in report
    assert "STALE AI NARRATIVE" not in report and "Old AI text" not in report
    assert "sk-do-not-leak-me" not in report
    for p in exports.values():
        assert p.exists() and p.stat().st_size > 0
    findings_export = json.loads(exports["findings"].read_text())
    assert len(findings_export["findings"]) == db.table_count("findings")
    assert all(f["evidence_refs"] for f in findings_export["findings"])
    iocs_export = json.loads(exports["iocs"].read_text())
    assert iocs_export["count"] == db.table_count("iocs")
    assert "sk-do-not-leak-me" not in exports["manifest"].read_text()
    csv_lines = exports["timeline"].read_text().splitlines()
    assert csv_lines[0].startswith("timestamp,source,kind,summary,entity,ref,evidence_id") and len(csv_lines) > 1
    db.close()
