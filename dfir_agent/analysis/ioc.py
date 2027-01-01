"""Indicator-of-compromise extraction, normalisation and persistence."""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from ..db import CaseDB
from ..utils import utc_now

# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------
_REFANG_RULES = [
    (re.compile(r"hxxps", re.I), "https"),
    (re.compile(r"hxxp", re.I), "http"),
    (re.compile(r"\[://\]|\(://\)|\{://\}"), "://"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[:\]|\(:\)|\{:}"), ":"),
    (re.compile(r"\[@\]|\(@\)|\[at\]", re.I), "@"),
    (re.compile(r"\[/\]|\(/\)"), "/"),
]


def refang(text: str) -> str:
    out = text
    for pattern, repl in _REFANG_RULES:
        out = pattern.sub(repl, out)
    return out


COMMON_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com", "windows.net", "msftncsi.com",
    "msftconnecttest.com", "live.com", "office.com", "office365.com", "outlook.com",
    "azure.com", "azurewebsites.net", "windowsazure.com", "sharepoint.com", "onedrive.com",
    "digicert.com", "verisign.com", "symantec.com", "sectigo.com", "globalsign.com",
    "letsencrypt.org", "w3.org", "schemas.microsoft.com", "w3schools.com", "google.com",
    "gstatic.com", "googleapis.com", "googleusercontent.com", "mozilla.org", "mozilla.net",
    "firefox.com", "apple.com", "icloud.com", "amazon.com", "aws.amazon.com", "cloudfront.net",
    "akamaiedge.net", "akamai.net", "akamaitechnologies.com", "cloudflare.com", "github.com",
    "githubusercontent.com", "ubuntu.com", "canonical.com", "debian.org", "redhat.com",
    "adobe.com", "adobe.io", "java.com", "oracle.com", "python.org", "pypi.org",
    "nuget.org", "docker.com", "docker.io", "github.io", "gitlab.com", "slack.com",
    "skype.com", "teams.microsoft.com", "bing.com", "msn.com", "yahoo.com", "yimg.com",
    "gvt1.com", "gvt2.com", "google-analytics.com", "googlesyndication.com", "doubleclick.net",
    "msocsp.com", "msocsp.net", "microsoftonline.com", "msidentity.com", "aadcdn.msftauth.net",
    "msauth.net", "windowssecrets.com", "ntp.org", "pool.ntp.org", "time.windows.com",
    "ietf.org", "rfc-editor.org", "xmlsoap.org", "purl.org", "openxmlformats.org",
}


# Conservative TLD allowlist for raw memory-string domain extraction. Memory dumps contain
# countless .NET namespaces / identifiers with dots; exotic new gTLDs are rarely worth the noise there.
MEM_STRING_TLDS = frozenset({
    "com", "net", "org", "edu", "gov", "mil", "int", "io", "co", "ai", "app", "dev", "info", "biz",
    "ru", "cn", "de", "uk", "fr", "nl", "br", "in", "ir", "su", "ua", "it", "es", "se", "no", "fi",
    "ch", "at", "be", "cz", "dk", "gr", "hu", "ro", "tr", "vn", "id", "pk", "sa", "ae", "il", "eg", "za",
    "ng", "ke", "mx", "ar", "cl", "pe", "top", "xyz", "online", "site", "club", "shop", "live", "icu", "cc",
    "tk", "ml", "ga", "cf", "gq", "ws", "me", "tv", "us", "ca", "au", "jp", "kr", "sg", "hk", "tw", "nz",
    "cloud", "host", "pro", "link", "click", "download", "stream", "win", "bid", "loan", "work", "date",
    "review", "country", "kim", "men", "party", "racing", "science", "trade", "webcam", "accountant", "faith",
    "cricket", "life", "world", "email", "today", "tips", "store", "tech", "space", "website", "press",
    "digital", "agency", "solutions", "services", "support", "systems", "network", "software", "security",
    "eu", "one", "pw", "to", "st", "sx", "bz", "tc", "gd", "ms", "nu", "la", "ly", "gl", "ee",
})

# Real gTLDs that overwhelmingly show up as code identifiers / namespaces rather than domains
# (e.g. VBScript "WScript.Shell", ".NET" namespaces like "Microsoft.PowerShell.Management").
NON_DOMAIN_TLDS = {
    "shell", "application", "window", "document", "scripting", "management", "automation",
    "dictionary", "collections", "forms", "controls", "reflection", "runtime", "interop",
    "diagnostics", "configuration", "cryptography", "threading", "componentmodel", "globalization",
    "remoting", "serialization", "security", "service", "services", "hosting", "activation",
}

FILE_EXT_BLOCKLIST = {
    "exe", "dll", "sys", "drv", "ocx", "cpl", "scr", "msi", "msp", "msu", "cab",
    "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "bat", "cmd", "hta",
    "txt", "log", "json", "xml", "html", "htm", "css", "scss", "jpg", "jpeg", "png", "gif",
    "bmp", "ico", "svg", "rar", "7z", "tar", "gz", "bz2", "xz", "db", "sqlite",
    "sqlite3", "mdb", "lnk", "ini", "cfg", "conf", "yaml", "yml", "csv", "pdf", "doc",
    "docx", "xls", "xlsx", "ppt", "pptx", "tmp", "bak", "old", "dat", "bin", "iso", "img",
    "vhdx", "vhd", "vmdk", "evtx", "evt", "pcap", "pcapng", "pyc", "bash", "pl",
    "rb", "go", "cs", "c", "h", "cpp", "hpp", "java", "class", "jar", "php", "phtml", "asp",
    "aspx", "ashx", "asmx", "jsp", "jspx", "ko", "lib", "a", "o", "obj", "pdb", "mui",
    "manifest", "config", "lock", "pid", "sock", "service", "reg", "inf", "gpd", "pol",
    "theme", "swp", "sav", "dmp", "core", "mod", "ts", "map", "woff", "woff2", "ttf", "eot",
    "part", "crdownload", "temp", "cache", "idx", "pack", "rev", "sample", "default",
}

_IPV4_RE = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])"
)
_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9_-])"
)
_URL_RE = re.compile(r"(?i)\bhttps?://[^\s\"'<>\\\]\[{}|^`]+")
_EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}(?![\w.-])")
_SHA256_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{64}(?![A-Fa-f0-9])")
_SHA1_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{40}(?![A-Fa-f0-9])")
_MD5_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{32}(?![A-Fa-f0-9])")
_WINPATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])[A-Za-z]:\\(?:[^\\/:*?\"<>|\s]+\\)*[^\\/:*?\"<>|\s]{1,180}"
)
_UNIXPATH_RE = re.compile(
    r"(?<![\w:/])/(?:tmp|var/tmp|dev/shm|etc|opt|srv|home|root|usr/local|var/www|var/spool|run|bin|usr/bin|proc)/[A-Za-z0-9_./@+%~-]{2,200}"
)
_REGKEY_RE = re.compile(
    r"(?i)(?:HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU|HKEY_CLASSES_ROOT|HKCR|HKEY_USERS|HKU|HKEY_CURRENT_CONFIG)\\[^\s\"'<>|]{3,300}"
)
_WIN_EVENT_IP_RE = re.compile(r"(?i)^(?:-|::|::1|localhost|0\.0\.0\.0|127\.0\.0\.1)$")
_DOMAIN_TLDS_COMMON = {"com", "net", "org", "io", "co", "info", "biz", "ru", "cn", "de", "uk", "fr", "nl", "br", "in", "ir", "kp", "su", "top", "xyz", "online", "site", "club", "shop", "live", "icu", "cc", "tk", "ml", "ga", "cf", "gq", "ws", "me", "tv", "us", "ca", "au", "jp", "kr", "ch", "se", "no", "es", "it", "ua", "tr", "vn", "id", "pk", "sa", "ae", "il", "edu", "gov", "mil", "int", "app", "dev", "cloud", "host", "pro", "link", "click", "download", "stream", "win", "bid", "loan", "work", "date", "review", "country", "kim", "men", "party", "racing", "science", "trade", "webcam", "accountant", "faith", "cricket", "pw", "to", "is", "st", "sx", "bz", "tc", "gd", "ms", "nu", "la", "ai", "ly", "gl", "be", "at", "cz", "dk", "fi", "gr", "hu", "ie", "lt", "lv", "ro", "sk", "si", "bg", "hr", "ba", "mk", "al", "ge", "az", "kz", "uz", "by", "am", "tj", "tm", "kg", "mn", "tw", "hk", "sg", "my", "th", "ph", "nz", "za", "ng", "ke", "eg", "ma", "tn", "dz", "ar", "cl", "mx", "pe", "ve", "ec", "uy", "bo", "cr", "pa", "do", "gt", "hn", "sv", "ni", "cu", "pr"}


@lru_cache(maxsize=1)
def known_tlds() -> frozenset[str]:
    """Load the IANA root-zone TLD list bundled in dfir_agent/data/tlds.txt."""
    path = Path(__file__).resolve().parent.parent / "data" / "tlds.txt"
    try:
        values = {
            ln.strip().lower()
            for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")
        }
        values.update(_DOMAIN_TLDS_COMMON)
        return frozenset(v for v in values if v.isascii() and v.isalpha())
    except OSError:
        return frozenset(_DOMAIN_TLDS_COMMON)


def is_known_tld(tld: str) -> bool:
    return tld.lower().strip(".") in known_tlds()


def common_domain(domain: str) -> bool:
    d = domain.lower().strip(".")
    if d.startswith("www."):
        d = d[4:]
    return any(d == c or d.endswith("." + c) for c in COMMON_DOMAINS)


def classify_ip(value: str) -> tuple[bool, bool]:
    """Return (is_public, is_usable)."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False, False
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
        return False, False
    return bool(ip.is_global), True


def _trim_url(url: str) -> str:
    url = url.rstrip(".,;:!?)]}\"'")
    # Balance a trailing ')' that belongs to the URL only if an opening '(' exists.
    while url.endswith(")") and url.count("(") < url.count(")"):
        url = url[:-1]
    return url


def extract_iocs(
    text: Any,
    *,
    types: Iterable[str] | None = None,
    refang_input: bool = True,
    tld_allowlist: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    """Extract candidate indicators from text. Stable order, de-duplicated."""
    if text is None:
        return []
    s = str(text)
    if not s or len(s) > 2_000_000:
        s = s[:2_000_000]
    if refang_input:
        s = refang(s)
    allowed = set(types) if types else {"url", "ipv4", "domain", "md5", "sha1", "sha256", "email", "win_path", "unix_path", "registry_key"}
    found: dict[tuple[str, str], dict[str, Any]] = {}
    allow_tlds = frozenset(t.lower().strip(".") for t in tld_allowlist) if tld_allowlist is not None else None

    def tld_ok(tld: str) -> bool:
        t = tld.lower().strip(".")
        if not is_known_tld(t) or t in NON_DOMAIN_TLDS:
            return False
        if allow_tlds is not None and t not in allow_tlds:
            return False
        return True

    # Mask filesystem/registry paths and URLs for network/hash scans so "C:\Windows\Microsoft.NET\...",
    # "http://host/update.sh" or a 32-hex filename segment do not produce phantom domains/hashes.
    # Domains/IPs inside URLs are added explicitly in the URL section below.
    scan_s = s
    for _path_re in (_WINPATH_RE, _REGKEY_RE, _UNIXPATH_RE):
        scan_s = _path_re.sub(lambda m: " " * len(m.group(0)), scan_s)
    scan_net = _URL_RE.sub(lambda m: " " * len(m.group(0)), scan_s)

    def add(ioc_type: str, value: str, normalized: str, *, is_public: bool = False, is_common: bool = False) -> None:
        if ioc_type not in allowed:
            return
        key = (ioc_type, normalized)
        if key in found or len(found) >= 400:
            return
        found[key] = {
            "type": ioc_type,
            "value": value[:500],
            "normalized": normalized[:500],
            "is_public": is_public,
            "is_common": is_common,
        }

    if "url" in allowed:
        for m in _URL_RE.finditer(s):
            raw = _trim_url(m.group(0))
            if len(raw) < 9:
                continue
            low = raw.lower()
            host_match = re.match(r"https?://([^/:?#]+)", low)
            host = host_match.group(1) if host_match else ""
            if not host or ("." not in host and host != "localhost"):
                continue
            host_clean = host.split("@")[-1]
            if "." in host_clean and not re.fullmatch(r"[\d.]+", host_clean):
                if not tld_ok(host_clean.rsplit(".", 1)[-1]):
                    continue
                add("domain", host_clean, host_clean, is_public=True, is_common=common_domain(host_clean))
            elif re.fullmatch(r"[\d.]+", host_clean):
                public, usable = classify_ip(host_clean)
                if usable:
                    add("ipv4", host_clean, host_clean, is_public=public)
            add("url", raw, low, is_public=bool(host) and not common_domain(host), is_common=common_domain(host))

    if "ipv4" in allowed:
        for m in _IPV4_RE.finditer(scan_net):
            raw = m.group(0)
            public, usable = classify_ip(raw)
            if not usable:
                continue
            if raw in {"0.0.0.0", "255.255.255.255"}:
                continue
            add("ipv4", raw, raw, is_public=public)

    if "domain" in allowed:
        for m in _DOMAIN_RE.finditer(scan_net):
            raw = m.group(0).rstrip(".").lower()
            if raw.count(".") > 8 or len(raw) > 253:
                continue
            tld = raw.rsplit(".", 1)[-1]
            if not re.fullmatch(r"[a-z]{2,24}", tld):
                continue
            if tld in FILE_EXT_BLOCKLIST or not tld_ok(tld):
                continue
            if raw in {"localhost.localdomain", "local"}:
                continue
            add("domain", raw, raw, is_public=True, is_common=common_domain(raw))

    if "email" in allowed:
        for m in _EMAIL_RE.finditer(scan_net):
            raw = m.group(0).strip(".").lower()
            domain = raw.rsplit("@", 1)[-1]
            if domain.rsplit(".", 1)[-1] in FILE_EXT_BLOCKLIST or not tld_ok(domain.rsplit(".", 1)[-1]):
                continue
            add("email", raw, raw, is_common=common_domain(domain))

    for kind, regex in (("sha256", _SHA256_RE), ("sha1", _SHA1_RE), ("md5", _MD5_RE)):
        if kind not in allowed:
            continue
        for m in regex.finditer(scan_net):
            raw = m.group(0).lower()
            # Reject trivial all-zero/all-same hex placeholders.
            if len(set(raw)) <= 3:
                continue
            add(kind, raw, raw, is_public=True)

    if "win_path" in allowed:
        for m in _WINPATH_RE.finditer(s):
            raw = m.group(0).rstrip(".,;:)]}\"'")
            if len(raw) < 4:
                continue
            add("win_path", raw, raw.lower())

    if "unix_path" in allowed:
        for m in _UNIXPATH_RE.finditer(s):
            raw = m.group(0).rstrip(".,;:)]}\"'")
            # Drop bare directory prefixes; require another path component.
            if raw.count("/") < 2 or len(raw) < 5:
                continue
            add("unix_path", raw, raw)

    if "registry_key" in allowed:
        for m in _REGKEY_RE.finditer(s):
            raw = m.group(0).rstrip(".,;:)]}\"'")
            add("registry_key", raw, raw.lower())

    return list(found.values())


class IOCIndex:
    """Stateful helper that persists IOCs and their evidence occurrences."""

    def __init__(self, db: CaseDB, case_id: int = 1):
        self.db = db
        self.case_id = case_id
        self._cache: dict[tuple[str, str], tuple[int, str | None, str | None]] = {}
        self._loaded = False

    def _load_cache(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        for row in self.db.conn.execute(
            "SELECT id, type, normalized, first_seen, last_seen FROM iocs WHERE case_id = ?",
            (self.case_id,),
        ):
            self._cache[(row["type"], row["normalized"])] = (int(row["id"]), row["first_seen"], row["last_seen"])

    def _get_or_create(self, ioc: dict[str, Any], seen_at: str | None, now: str) -> tuple[int, str | None, str | None]:
        self._load_cache()
        key = (ioc["type"], ioc["normalized"])
        cached = self._cache.get(key)
        if cached:
            return cached
        cur = self.db.conn.execute(
            "INSERT OR IGNORE INTO iocs (case_id, type, value, normalized, is_public, is_common, first_seen, last_seen, occurrence_count, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
            (
                self.case_id,
                ioc["type"],
                ioc["value"],
                ioc["normalized"],
                1 if ioc.get("is_public") else 0,
                1 if ioc.get("is_common") else 0,
                seen_at,
                seen_at,
                now,
            ),
        )
        if cur.lastrowid:
            ioc_id = int(cur.lastrowid)
        else:
            row = self.db.conn.execute(
                "SELECT id FROM iocs WHERE case_id = ? AND type = ? AND normalized = ?",
                (self.case_id, ioc["type"], ioc["normalized"]),
            ).fetchone()
            ioc_id = int(row["id"])
        entry = (ioc_id, seen_at, seen_at)
        self._cache[key] = entry
        return entry

    def add(
        self,
        ioc: dict[str, Any],
        *,
        evidence_id: int | None,
        source: str,
        ref_table: str | None,
        ref_id: int | None,
        context: str | None = None,
        seen_at: str | None = None,
    ) -> int:
        now = utc_now()
        seen_at = seen_at or now
        ioc_id, first_seen, last_seen = self._get_or_create(ioc, seen_at, now)
        cur = self.db.conn.execute(
            "INSERT OR IGNORE INTO ioc_occurrences (ioc_id, evidence_id, source, ref_table, ref_id, context, seen_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (ioc_id, evidence_id, source, ref_table, ref_id, (context or "")[:300] or None, seen_at),
        )
        if cur.rowcount:
            new_first = min(x for x in (first_seen, seen_at) if x) if (first_seen or seen_at) else None
            new_last = max(x for x in (last_seen, seen_at) if x) if (last_seen or seen_at) else None
            self.db.conn.execute(
                "UPDATE iocs SET occurrence_count = occurrence_count + 1, first_seen = ?, last_seen = ? WHERE id = ?",
                (new_first, new_last, ioc_id),
            )
            self._cache[(ioc["type"], ioc["normalized"])] = (ioc_id, new_first, new_last)
        return ioc_id

    def index_text(
        self,
        text: Any,
        *,
        evidence_id: int | None,
        source: str,
        ref_table: str | None,
        ref_id: int | None,
        context: str | None = None,
        timestamp: str | None = None,
        types: Iterable[str] | None = None,
        max_iocs: int = 60,
        tld_allowlist: Iterable[str] | None = None,
    ) -> list[int]:
        iocs = extract_iocs(text, types=types, tld_allowlist=tld_allowlist)
        ids: list[int] = []
        for ioc in iocs[:max_iocs]:
            ids.append(
                self.add(
                    ioc,
                    evidence_id=evidence_id,
                    source=source,
                    ref_table=ref_table,
                    ref_id=ref_id,
                    context=context or str(text)[:300],
                    seen_at=timestamp,
                )
            )
        return ids

    def commit(self) -> None:
        self.db.conn.commit()


def is_private_or_local_ip(value: str | None) -> bool:
    if not value:
        return True
    val = value.strip().strip("[]")
    if _WIN_EVENT_IP_RE.match(val):
        return True
    try:
        ip = ipaddress.ip_address(val.split("%")[0])
    except ValueError:
        return True
    return not ip.is_global
