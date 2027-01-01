from dfir_agent.analysis.ioc import (
    IOCIndex,
    classify_ip,
    extract_iocs,
    is_private_or_local_ip,
    known_tlds,
    refang,
)
from dfir_agent.db import CaseDB


def test_refang_and_tld_validation():
    assert refang("hxxps://evil[.]com[:]443/a") == "https://evil.com:443/a"
    assert refang("hxxp://bad[.]xyz") == "http://bad.xyz"
    assert "xyz" in known_tlds()
    found = extract_iocs("contact hxxps://evil[.]com/a and bad-domain[.]top and not-a-domain.invalidtld")
    vals = {(f["type"], f["normalized"]) for f in found}
    assert ("url", "https://evil.com/a") in vals
    assert ("domain", "evil.com") in vals
    assert ("domain", "bad-domain.top") in vals
    assert all("invalidtld" not in v for _, v in vals)


def test_paths_do_not_create_phantom_domains_or_hashes():
    text = (
        r"ObjectName=C:\Windows\Microsoft.NET\Framework\v2.0.50727\webengine.dll "
        r"Path=C:\Windows\winsxs\Temp\PendingRenames\de5a6dc369d9d10186000000140f900d.desktop.ini "
        r"Key=C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys\fad662b360941f26a1193357aab3c12d_a7b657c1"
    )
    found = extract_iocs(text)
    types = {f["type"] for f in found}
    assert "domain" not in types
    assert "md5" not in types
    assert "win_path" in types


def test_real_indicators_are_extracted():
    sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    text = (
        "connect to 185.220.101.1:4444 via https://cdn.evil-update.xyz/stage2.bin "
        f"sample sha256 {sha256} mail attacker@evil-mail.top "
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run /tmp/drop.sh"
    )
    found = {(f["type"], f["normalized"]): f for f in extract_iocs(text)}
    assert found[("ipv4", "185.220.101.1")]["is_public"] is True
    assert ("url", "https://cdn.evil-update.xyz/stage2.bin") in found
    assert ("domain", "cdn.evil-update.xyz") in found
    assert ("sha256", sha256) in found
    assert ("email", "attacker@evil-mail.top") in found
    assert ("registry_key", r"hklm\software\microsoft\windows\currentversion\run") in found
    assert ("unix_path", "/tmp/drop.sh") in found


def test_private_ip_classification():
    assert classify_ip("10.0.0.5") == (False, True)
    assert classify_ip("185.220.101.1") == (True, True)
    assert classify_ip("127.0.0.1")[0] is False
    assert is_private_or_local_ip("192.168.1.10") is True
    assert is_private_or_local_ip("8.8.8.8") is False
    assert is_private_or_local_ip("not-an-ip") is True


def test_memory_string_tld_allowlist_filters_namespaces():
    text = r"C:\Windows\Microsoft.NET\Framework\v2.0.50727\webengine.dll microsoft.powershell.management evil-domain.xyz"
    found = extract_iocs(text, types=["domain", "win_path"], tld_allowlist=["com", "net", "xyz", "org"])
    domains = [f["normalized"] for f in found if f["type"] == "domain"]
    assert domains == ["evil-domain.xyz"]


def test_ioc_index_persistence_and_counts():
    db = CaseDB(":memory:")
    db.ensure_case("t")
    idx = IOCIndex(db)
    idx.index_text("ping 185.220.101.1 and 185.220.101.1", evidence_id=1, source="test", ref_table="evtx", ref_id=1)
    idx.index_text("again 185.220.101.1", evidence_id=1, source="test", ref_table="evtx", ref_id=2)
    db.conn.commit()
    rows = db.conn.execute("SELECT type, value, occurrence_count FROM iocs").fetchall()
    assert len(rows) == 1 and rows[0]["occurrence_count"] == 2 and rows[0]["value"] == "185.220.101.1"
    # duplicate occurrence for same (ioc, table, ref) must not inflate counts
    idx.index_text("185.220.101.1", evidence_id=1, source="test", ref_table="evtx", ref_id=1)
    db.conn.commit()
    assert db.conn.execute("SELECT occurrence_count FROM iocs").fetchone()[0] == 2
    db.close()
