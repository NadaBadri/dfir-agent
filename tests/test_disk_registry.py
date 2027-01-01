from __future__ import annotations

import json
import lzma
import shutil
from pathlib import Path

import pytest

from dfir_agent.analysis.detections import run_all_detections, rule_registry
from dfir_agent.analysis.ioc import IOCIndex
from dfir_agent.db import CaseDB
from dfir_agent.parsers.disk_parser import (
    _parse_bodyfile_line,
    _parse_mmls,
    classify_disk_path,
    parse_disk,
)
from dfir_agent.parsers.evtx_parser import import_evtx_file
from dfir_agent.parsers.registry_parser import classify_hive, parse_registry_hive
from tests.conftest import FIXTURES, make_ext4_image


def test_parse_mmls_and_bodyfile_helpers():
    mmls = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000000000   0000000001   Unallocated
002:  000:000   0000000001   0000000350   0000000350   Linux (0x83)
006:  001:000   0000000352   0000002879   0000002528   Linux (0x83)
"""
    parts = _parse_mmls(mmls)
    assert [(p["slot"], p["start"], p["length"]) for p in parts] == [("002:000:000", 1, 350), ("006:001:000", 352, 2528)]
    rec = _parse_bodyfile_line("0|/tmp/a|b.txt (deleted)|17|r/rrw-r--r--|1000|1000|7|1572528228|1572528228|1572528228|1572528228")
    assert rec is not None
    assert rec["name"] == "/tmp/a|b.txt" and rec["deleted"] is True and rec["inode"] == "17"
    assert rec["mtime"] == "2019-10-31T13:23:48.000000Z"
    assert _parse_bodyfile_line("garbage") is None


def test_classify_disk_path():
    assert classify_disk_path("/var/www/html/shell.php") == "webshell"
    assert classify_disk_path("/var/www/html/index.html") == "other"
    assert classify_disk_path("/etc/cron.d/backup") == "persistence"
    assert classify_disk_path("/home/alice/.ssh/authorized_keys") == "persistence"
    assert classify_disk_path("/tmp/drop.sh") == "suspicious_script"
    assert classify_disk_path("/Users/Public/updater.exe") == "executable_suspicious"
    assert classify_disk_path("/Windows/System32/config/SYSTEM") == "registry_hive"
    assert classify_disk_path("/Windows/System32/winevt/Logs/Security.evtx") == "evtx"
    assert classify_disk_path("/Users/alice/NTUSER.DAT") == "registry_hive"
    assert classify_disk_path("/etc/shadow") == "sensitive"
    assert classify_disk_path("/home/alice", is_dir=True) == "directory"
    assert classify_hive("/x/24_SYSTEM", "24_SYSTEM") == "system"
    assert classify_hive("/x/NTUSER.DAT", "NTUSER.DAT") == "ntuser"


def test_parse_e01_split_image_uses_pyewf_cache_and_cleans_up(tmp_path, monkeypatch):
    monkeypatch.setattr("dfir_agent.parsers.disk_parser.find_executable", lambda name: shutil.which(name))
    db = CaseDB(":memory:")
    db.ensure_case("e01")
    eid, _ = db.add_evidence(path=str(FIXTURES / "image-split.E01"), sha256="1" * 64, size=1, kind="disk", subtype="ewf")
    stats = parse_disk(db, eid, FIXTURES / "image-split.E01", IOCIndex(db), artifacts_dir=tmp_path / "case" / "artifacts", subtype="ewf")
    assert stats["converted_from_ewf"] is True
    assert stats["filesystems"] == [{"slot": "006:001:000", "offset": 352, "fs_type": "Ext2"}]
    assert stats["files"] == 1
    assert stats["ewf"]["media_size"] == 1474560
    assert len(stats["ewf"]["segments"]) == 2
    assert stats["ewf"]["hash_values"]["MD5"] == "38ea5af8a80e16e46c095c9110242fc0"
    # Raw cache is removed by default (kept only when configured).
    cache = tmp_path / "case" / "artifacts" / "disk" / "cache" / "ev_1.raw"
    assert not cache.exists()
    part = db.conn.execute("SELECT * FROM disk_partitions").fetchone()
    assert part["fs_type"] == "Ext2" and part["start_sector"] == 352
    assert db.conn.execute("SELECT COUNT(*) FROM disk_files WHERE path = '/lost+found'").fetchone()[0] == 1
    db.close()


def test_parse_synthetic_ext4_disk_full_pipeline(tmp_path, monkeypatch):
    monkeypatch.setattr("dfir_agent.parsers.disk_parser.find_executable", lambda name: shutil.which(name))
    root = tmp_path / "root"
    img = make_ext4_image(root, tmp_path, with_evtx=True, with_hives=True, deleted=True)
    db = CaseDB(":memory:")
    db.ensure_case("disk-e2e")
    eid, _ = db.add_evidence(path=str(img), sha256="2" * 64, size=img.stat().st_size, kind="disk", subtype="raw")
    stats = parse_disk(db, eid, img, IOCIndex(db), artifacts_dir=tmp_path / "case" / "artifacts")
    assert stats["filesystems"][0]["fs_type"] == "Ext4" and stats["filesystems"][0]["offset"] == 0
    assert stats["files"] >= 30
    assert stats["extracted"] >= 7
    assert stats["extracted_evtx"] == 1 and stats["evtx_records"] == 2261
    assert stats["registry_hives"] == 2
    assert stats["registry_entries"] > 450

    # Categories, deletion flag and extracted content
    cats = {r["category"] for r in db.conn.execute("SELECT category FROM disk_files")}
    assert {"webshell", "persistence", "suspicious_script", "registry_hive", "evtx"} <= cats
    deleted = db.conn.execute("SELECT * FROM disk_files WHERE path = '/root/old_notes.txt'").fetchone()
    assert deleted is not None and deleted["deleted"] == 1
    webshell = db.conn.execute("SELECT * FROM disk_files WHERE path = '/var/www/html/shell.php'").fetchone()
    assert webshell["extracted_path"] and webshell["sha256"]
    assert "webshell_content" in json.loads(webshell["flags_json"])
    extracted = (tmp_path / "case" / webshell["extracted_path"]).read_text()
    assert "eval($_POST" in extracted
    cron = db.conn.execute("SELECT * FROM disk_files WHERE path = '/etc/cron.d/backup'").fetchone()
    assert "pattern:shell_download_pipe" in json.loads(cron["flags_json"])
    keyfile = db.conn.execute("SELECT * FROM disk_files WHERE path = '/home/alice/.ssh/authorized_keys'").fetchone()
    assert "ssh_key_added" in json.loads(keyfile["flags_json"])

    reg_cats = {r["category"] for r in db.conn.execute("SELECT DISTINCT category FROM registry_entries")}
    assert {"service", "userassist", "run_key", "lsa", "session_manager"} <= reg_cats
    assert db.conn.execute("SELECT COUNT(*) FROM registry_entries WHERE category = 'service'").fetchone()[0] > 400
    # Extracted EVTX was parsed, timeline includes its events
    assert db.conn.execute("SELECT COUNT(*) FROM evtx_records WHERE source_file LIKE '%Security.evtx'").fetchone()[0] == 2261

    run_all_detections(db)
    findings = db.list_findings()
    rules = {f["rule_id"] for f in findings}
    assert {"suspicious:shell_download_pipe", "suspicious:linux_reverse_shell", "suspicious:encoded_powershell", "disk_webshell", "disk_persistence_file"} <= rules
    # No false LSA/Session Manager findings from the stock SYSTEM hive
    titles = " | ".join(f["title"] for f in findings)
    assert "LSA package modification" not in titles
    assert "Session Manager modification" not in titles
    # Every reference is valid
    for f in findings:
        valid, invalid = db.validate_refs(f["evidence_refs_json"])
        assert invalid == [] and valid == f["evidence_refs_json"]
    db.close()


def test_duplicate_extracted_evtx_is_skipped_when_direct_evidence_exists(tmp_path, monkeypatch):
    monkeypatch.setattr("dfir_agent.parsers.disk_parser.find_executable", lambda name: shutil.which(name))
    root = tmp_path / "root"
    img = make_ext4_image(root, tmp_path, with_evtx=True, with_hives=False, deleted=False)
    db = CaseDB(":memory:")
    db.ensure_case("dedupe")
    from dfir_agent.utils import sha256_file

    ev_eid, _ = db.add_evidence(path=str(FIXTURES / "security.evtx"), sha256=sha256_file(FIXTURES / "security.evtx"), size=1, kind="evtx")
    ev_stats = import_evtx_file(db, ev_eid, FIXTURES / "security.evtx", IOCIndex(db))
    db.conn.commit()
    assert ev_stats["parsed"] == 2261
    disk_eid, _ = db.add_evidence(path=str(img), sha256="d" * 64, size=img.stat().st_size, kind="disk", subtype="raw")
    stats = parse_disk(db, disk_eid, img, IOCIndex(db), artifacts_dir=tmp_path / "case" / "artifacts")
    assert stats["duplicate_evtx_skipped"] == 1
    assert stats["evtx_records"] == 0 and stats["extracted_evtx"] == 0
    assert db.conn.execute("SELECT COUNT(*) FROM evtx_records").fetchone()[0] == 2261
    flags_row = db.conn.execute("SELECT flags_json FROM disk_files WHERE category = 'evtx'").fetchone()
    assert "duplicate_evtx_of_evidence:1" in json.loads(flags_row["flags_json"])
    skipped = db.conn.execute("SELECT * FROM tool_runs WHERE tool = 'evtx_parser' AND status = 'skipped'").fetchone()
    assert skipped is not None and "duplicate_evtx_of_evidence:1" in skipped["summary"]
    db.close()


def test_parse_plain_ext4_plaso_fixture(tmp_path, monkeypatch):
    monkeypatch.setattr("dfir_agent.parsers.disk_parser.find_executable", lambda name: shutil.which(name))
    db = CaseDB(":memory:")
    db.ensure_case("plaso-ext4")
    eid, _ = db.add_evidence(path=str(FIXTURES / "ext4_with_binaries.dd"), sha256="3" * 64, size=1, kind="disk", subtype="raw")
    stats = parse_disk(db, eid, FIXTURES / "ext4_with_binaries.dd", IOCIndex(db), artifacts_dir=tmp_path / "case" / "artifacts")
    assert stats["filesystems"] == [{"slot": "fs", "offset": 0, "fs_type": "Ext4"}]
    assert stats["files"] == 9
    paths = {r["path"] for r in db.conn.execute("SELECT path FROM disk_files")}
    assert "/home/echo" in paths and "/bin/bzcat" in paths
    db.close()


def test_registry_parser_ntuser_and_system(tmp_path):
    db = CaseDB(":memory:")
    db.ensure_case("registry")
    eid, _ = db.add_evidence(path="/tmp/disk", sha256="4" * 64, size=1, kind="disk")

    nt = parse_registry_hive(db, eid, FIXTURES / "NTUSER.DAT", hive_name="NTUSER.DAT", hive_type="ntuser", hive_relpath="Users/alice/NTUSER.DAT")
    assert nt["hive_type"] == "ntuser" and nt["errors"] == []
    assert nt["entries"] > 60
    cats = {r["category"]: r["c"] for r in db.conn.execute("SELECT category, COUNT(*) c FROM registry_entries GROUP BY category")}
    assert cats.get("userassist", 0) == 62 and cats.get("run_key", 0) >= 1
    run = db.conn.execute("SELECT * FROM registry_entries WHERE category = 'run_key' LIMIT 1").fetchone()
    assert "Sidebar" in run["value_name"] or "Sidebar" in run["value_data"]
    db.conn.execute("DELETE FROM registry_entries")
    db.conn.commit()

    system_hive = tmp_path / "SYSTEM"
    with lzma.open(FIXTURES / "SYSTEM.xz", "rb") as src, open(system_hive, "wb") as dst:
        shutil.copyfileobj(src, dst)
    st = parse_registry_hive(db, eid, system_hive, hive_name="SYSTEM", hive_type="system", hive_relpath="Windows/System32/config/SYSTEM")
    assert st["errors"] == [] and st["control_set"] == "ControlSet001"
    cats = {r["category"]: r["c"] for r in db.conn.execute("SELECT category, COUNT(*) c FROM registry_entries GROUP BY category")}
    assert cats.get("service", 0) > 400
    assert cats.get("lsa", 0) == 3
    # LSA values are plain newline-joined lists, not JSON arrays
    sec = db.conn.execute("SELECT value_data FROM registry_entries WHERE category = 'lsa' AND value_name = 'Security Packages'").fetchone()
    assert set(sec["value_data"].split()) == {"kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u"}
    assert rule_registry(db) == 0
    db.close()
