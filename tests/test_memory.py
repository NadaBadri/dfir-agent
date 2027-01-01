from __future__ import annotations

import json
import time

import pytest

from dfir_agent.analysis.detections import run_all_detections
from dfir_agent.analysis.ioc import IOCIndex
from dfir_agent.db import CaseDB
from dfir_agent.parsers import memory_parser
from dfir_agent.parsers.memory_parser import (
    normalize_cmdlines,
    normalize_connections,
    normalize_malfind,
    normalize_processes,
    normalize_services,
    normalize_windows_info,
    parse_memory,
    parse_vol_json,
)
from tests.conftest import write_fake_memory


def test_parse_vol_json_shapes():
    assert parse_vol_json("\n[]\n") == []
    assert parse_vol_json("not json at all") is None
    assert parse_vol_json("garbage") is None
    nested = json.dumps([{"PID": 4, "Name": "System", "__children": [{"PID": 100, "Name": "child", "__children": []}]}])
    rows = parse_vol_json("prefix\n\n" + nested + "\n")
    assert [r["PID"] for r in rows] == [4, 100]
    assert all("__children" not in r for r in rows)


def test_normalizers_accept_volatility_column_variants():
    info = normalize_windows_info([{"Variable": "NtMajorVersion", "Value": "10"}, {"Key": "K", "Data": "v"}])
    assert info == {"NtMajorVersion": "10", "K": "v"}

    procs = normalize_processes(
        [
            {"PID": 4, "PPID": 0, "ImageFileName": "System", "Threads": 55, "Handles": 100, "SessionId": None, "Wow64": False, "CreateTime": "2024-01-01T00:00:00+00:00", "ExitTime": None},
            {"PID": 100, "PPID": 4, "ImageFileName": "smss.exe", "Threads": 2, "Handles": 30, "SessionId": 0, "Wow64": False, "CreateTime": None, "ExitTime": None},
        ]
    )
    assert [p["name"] for p in procs] == ["System", "smss.exe"]
    assert procs[0]["create_time"] == "2024-01-01T00:00:00.000000Z" and procs[0]["wow64"] == 0
    linux = normalize_processes([{"PID": 1, "PPID": 0, "COMM": "systemd", "UID": 0, "CREATION TIME": "2024-01-01T00:00:00Z"}], "linux")
    assert linux[0]["name"] == "systemd" and linux[0]["uid"] == 0

    cmds = normalize_cmdlines([{"PID": 100, "Process": "cmd.exe", "Args": "cmd.exe /c whoami"}, {"PID": 101, "Process": "x", "Args": None}])
    assert cmds[0]["args"] == "cmd.exe /c whoami" and cmds[1]["args"] is None

    win_conns = normalize_connections([{"Proto": "TCPv4", "LocalAddr": "10.0.0.5", "LocalPort": 50000, "ForeignAddr": "185.220.101.1", "ForeignPort": 4444, "State": "ESTABLISHED", "PID": 2222, "Owner": "powershell.exe", "Created": "2024-01-01T00:00:00Z"}])
    assert win_conns[0]["remote_addr"] == "185.220.101.1" and win_conns[0]["process"] == "powershell.exe"
    linux_conns = normalize_connections([{"Process Name": "curl", "PID": 7, "Proto": "TCP", "Source Addr": "10.0.0.5", "Source Port": "12345", "Destination Addr": "1.2.3.4", "Destination Port": "443", "State": "ESTABLISHED"}], "linux")
    assert linux_conns[0]["remote_port"] == 443 and linux_conns[0]["process"] == "curl"

    malf = normalize_malfind([{"PID": 2222, "Process": "powershell.exe", "Start VPN": "0x1000", "End VPN": "0x2000", "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "4d 5a " * 100, "Disasm": "jmp eax", "Notes": "MZ header"}])
    assert malf[0]["protection"] == "PAGE_EXECUTE_READWRITE" and len(malf[0]["hexdump_preview"]) <= 401

    svcs = normalize_services([{"PID": 800, "Name": "EvilSvc", "Display": "Evil", "State": "SERVICE_RUNNING", "Type": "SERVICE_WIN32_OWN_PROCESS", "Binary": "C:\\Users\\Public\\evil.exe"}])
    assert svcs[0]["name"] == "EvilSvc" and svcs[0]["binary"].endswith("evil.exe")


def test_parse_memory_with_mocked_volatility(monkeypatch, tmp_path):
    mem = tmp_path / "sample.mem"
    mem.write_bytes(b"fake memory image")

    fake_results = {
        "banners.Banners": [{"Offset": "0x0", "Banner": "Windows 10 kernel"}],
        "windows.info.Info": [{"Variable": "NtMajorVersion", "Value": "10"}, {"Variable": "NtMinorVersion", "Value": "0"}, {"Variable": "CSDVersion", "Value": "Windows 10"}],
        "windows.pslist.PsList": [
            {"PID": 4, "PPID": 0, "ImageFileName": "System", "Threads": 100, "Handles": 500, "SessionId": None, "Wow64": False, "CreateTime": None, "ExitTime": None},
            {"PID": 1000, "PPID": 4, "ImageFileName": "explorer.exe", "Threads": 30, "Handles": 800, "SessionId": 1, "Wow64": False, "CreateTime": "2024-01-01T00:00:00Z", "ExitTime": None},
            {"PID": 2222, "PPID": 1000, "ImageFileName": "powershell.exe", "Threads": 5, "Handles": 300, "SessionId": 1, "Wow64": False, "CreateTime": "2024-01-01T00:10:00Z", "ExitTime": None},
            {"PID": 3333, "PPID": 2222, "ImageFileName": "mimikatz.exe", "Threads": 2, "Handles": 90, "SessionId": 1, "Wow64": True, "CreateTime": "2024-01-01T00:11:00Z", "ExitTime": None},
        ],
        "windows.psscan.PsScan": [
            {"PID": 4, "PPID": 0, "ImageFileName": "System", "CreateTime": None},
            {"PID": 2222, "PPID": 1000, "ImageFileName": "powershell.exe", "CreateTime": "2024-01-01T00:10:00Z"},
            {"PID": 4444, "PPID": 1000, "ImageFileName": "hidden.exe", "Threads": 1, "Handles": 10, "CreateTime": "2024-01-01T00:12:00Z", "ExitTime": None},
        ],
        "windows.cmdline.CmdLine": [
            {"PID": 1000, "Process": "explorer.exe", "Args": "C:\\Windows\\explorer.exe"},
            {"PID": 2222, "Process": "powershell.exe", "Args": "powershell.exe -NoP -W hidden -EncodedCommand SQBFAFgA"},
            {"PID": 3333, "Process": "mimikatz.exe", "Args": 'mimikatz.exe "sekurlsa::logonpasswords" exit'},
            {"PID": 4444, "Process": "hidden.exe", "Args": "C:\\Users\\Public\\hidden.exe"},
        ],
        "windows.netscan.NetScan": [
            {"Proto": "TCPv4", "LocalAddr": "10.0.0.5", "LocalPort": 50000, "ForeignAddr": "185.220.101.1", "ForeignPort": 4444, "State": "ESTABLISHED", "PID": 2222, "Owner": "powershell.exe", "Created": "2024-01-01T00:15:00Z"},
            {"Proto": "TCPv4", "LocalAddr": "0.0.0.0", "LocalPort": 445, "ForeignAddr": "0.0.0.0", "ForeignPort": 0, "State": "LISTENING", "PID": 4, "Owner": "System", "Created": None},
        ],
        "windows.malfind.Malfind": [
            {"PID": 2222, "Process": "powershell.exe", "Start VPN": "0x1000", "End VPN": "0x2000", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 4, "PrivateMemory": 1, "Hexdump": "4d 5a 90 00", "Disasm": "jmp eax", "Notes": "MZ header"},
        ],
        "windows.svcscan.SvcScan": [
            {"PID": 800, "Name": "EvilSvc", "Display": "Updater", "State": "SERVICE_RUNNING", "Type": "SERVICE_WIN32_OWN_PROCESS", "Binary": "C:\\Users\\Public\\evil.exe"},
            {"PID": 900, "Name": "Dhcp", "Display": "DHCP Client", "State": "SERVICE_RUNNING", "Type": "SERVICE_WIN32_SHARE_PROCESS", "Binary": "C:\\Windows\\System32\\svchost.exe -k LocalServiceNetworkRestricted"},
        ],
        "windows.scheduled_tasks.ScheduledTasks": [
            {"Task Name": "\\Updater", "Action": "powershell -enc SQBFAFgA", "Enabled": True},
        ],
    }
    calls = []

    def fake_run(vol_path, image, plugin, *, timeout=240, offline=False):
        calls.append(plugin)
        return {"ok": True, "rows": fake_results.get(plugin, []), "duration_ms": 3, "timed_out": False, "returncode": 0, "error": None}

    monkeypatch.setattr(memory_parser, "locate_volatility", lambda: "/fake/vol")
    monkeypatch.setattr(memory_parser, "run_vol_plugin", fake_run)

    db = CaseDB(":memory:")
    db.ensure_case("mem mock")
    eid, _ = db.add_evidence(path=str(mem), sha256="5" * 64, size=len(b"x"), kind="memory", subtype="raw")
    stats = parse_memory(db, eid, mem, IOCIndex(db), artifacts_dir=tmp_path / "case" / "artifacts", vol_profile="standard", skip_strings=True)
    assert stats["os_family"] == "windows"
    assert "banners.Banners" in calls and "windows.pslist.PsList" in calls and "windows.psscan.PsScan" in calls
    assert stats["processes"] == 5  # 4 pslist + 1 psscan-only
    procs = {r["name"]: r for r in db.conn.execute("SELECT * FROM memory_processes")}
    assert procs["hidden.exe"]["source"] == "psscan" and procs["hidden.exe"]["suspicious"] == 1
    assert procs["mimikatz.exe"]["suspicious"] == 1 and "Known offensive" in procs["mimikatz.exe"]["suspicious_reason"]
    assert procs["powershell.exe"]["suspicious"] == 1 and "Suspicious command line" in procs["powershell.exe"]["suspicious_reason"]
    assert "EncodedCommand" in procs["powershell.exe"]["cmdline"]
    assert stats["connections"] == 2 and stats["malfind"] == 1 and stats["services"] == 2
    assert db.conn.execute("SELECT COUNT(*) FROM registry_entries WHERE category = 'scheduled_task'").fetchone()[0] == 1
    assert db.conn.execute("SELECT COUNT(*) FROM tool_runs WHERE tool = 'volatility3' AND status = 'ok'").fetchone()[0] >= 8
    assert db.conn.execute("SELECT COUNT(*) FROM iocs WHERE value = '185.220.101.1'").fetchone()[0] == 1
    assert stats["info"]["NtMajorVersion"] == "10"

    run_all_detections(db)
    rules = {f["rule_id"] for f in db.list_findings()}
    assert {"memory_malfind", "memory_hidden_process", "memory_known_tool", "memory_external_connection", "memory_suspicious_service", "suspicious:encoded_powershell", "suspicious:credential_dumping"} <= rules
    for f in db.list_findings():
        valid, invalid = db.validate_refs(f["evidence_refs_json"])
        assert invalid == [] and set(valid) == set(f["evidence_refs_json"])
    malf = [f for f in db.list_findings() if f["rule_id"] == "memory_malfind"][0]
    assert "powershell.exe" in malf["title"] and malf["severity"] == "high"
    assert any(r.startswith("malfind:") for r in malf["evidence_refs_json"])
    net = [f for f in db.list_findings() if f["rule_id"] == "memory_external_connection"][0]
    assert "185.220.101.1:4444" in net["title"]
    svc = [f for f in db.list_findings() if f["rule_id"] == "memory_suspicious_service"][0]
    assert svc["title"] == "Suspicious service binary path: EvilSvc"
    db.close()


def test_memory_strings_fallback_when_volatility_missing(monkeypatch, tmp_path):
    mem = write_fake_memory(tmp_path / "fake.mem")
    monkeypatch.setattr(memory_parser, "locate_volatility", lambda: None)
    db = CaseDB(":memory:")
    db.ensure_case("mem fallback")
    eid, _ = db.add_evidence(path=str(mem), sha256="6" * 64, size=mem.stat().st_size, kind="memory", subtype="raw")
    stats = parse_memory(db, eid, mem, IOCIndex(db), artifacts_dir=tmp_path / "case" / "artifacts", vol_profile="quick")
    assert stats["warnings"] and "Volatility 3 CLI" in stats["warnings"][0]
    assert stats["processes"] == 0 and stats["string_hits"] >= 3
    iocs = {r["value"] for r in db.conn.execute("SELECT value FROM iocs")}
    assert "185.220.101.1" in iocs
    assert "cdn.evil-update.xyz" in iocs
    # Phantom namespace domains from raw memory strings are filtered
    assert "microsoft.net" not in iocs and "microsoft.powershell.management" not in iocs
    hit_patterns = {r["pattern_id"] for r in db.conn.execute("SELECT pattern_id FROM memory_string_hits")}
    assert {"encoded_powershell", "credential_dumping"} <= hit_patterns
    run_all_detections(db)
    rules = {f["rule_id"] for f in db.list_findings()}
    assert {"suspicious:encoded_powershell", "suspicious:credential_dumping"} <= rules
    ps = [f for f in db.list_findings() if f["rule_id"] == "suspicious:encoded_powershell"][0]
    assert any(r.startswith("strhit:") for r in ps["evidence_refs_json"])
    skipped = db.conn.execute("SELECT * FROM tool_runs WHERE tool = 'volatility3' AND status = 'skipped'").fetchone()
    assert skipped is not None
    db.close()
