"""Command-line and content heuristics shared by EVTX, memory and disk analysis."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SuspiciousPattern:
    id: str
    title: str
    regex: re.Pattern[str]
    severity: str
    confidence: str
    category: str
    mitre: tuple[str, ...]
    description: str
    recommendation: str


def _p(
    pid: str,
    title: str,
    pattern: str,
    severity: str,
    confidence: str,
    category: str,
    mitre: tuple[str, ...],
    description: str,
    recommendation: str,
    flags: int = re.IGNORECASE,
) -> SuspiciousPattern:
    return SuspiciousPattern(
        id=pid,
        title=title,
        regex=re.compile(pattern, flags),
        severity=severity,
        confidence=confidence,
        category=category,
        mitre=mitre,
        description=description,
        recommendation=recommendation,
    )


PATTERNS: tuple[SuspiciousPattern, ...] = (
    _p(
        "encoded_powershell",
        "Encoded or in-memory PowerShell execution",
        r"\b(?:powershell|pwsh)(?:\.exe)?\b.{0,500}?(?:-enc(?:odedcommand)?\b|-e\s+[A-Za-z0-9+/=]{16,}|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|net\.webclient|hidden\s+-enc)",
        "high",
        "high",
        "execution",
        ("T1059.001", "T1027"),
        "PowerShell was invoked with encoded commands, in-memory download primitives or hidden-window execution flags.",
        "Block encoded PowerShell via AppLocker/WDAC or Constrained Language Mode; inspect the full script block / command line and isolate the host.",
    ),
    _p(
        "certutil_download",
        "Certutil used for download or decode",
        r"\bcertutil(?:\.exe)?\b.{0,300}?(?:-urlcache|-verifyctl|-split|https?://)",
        "high",
        "high",
        "ingress_tool_transfer",
        ("T1105", "T1140"),
        "Certutil (a signed Windows binary) was used to fetch or decode content, a common LOLBin download technique.",
        "Retrieve the downloaded payload from disk/proxy logs, block the destination, and restrict certutil execution where feasible.",
    ),
    _p(
        "bitsadmin_download",
        "Bitsadmin used for file transfer",
        r"\bbitsadmin(?:\.exe)?\b.{0,300}?(?:/transfer|/addfile|https?://)",
        "high",
        "high",
        "ingress_tool_transfer",
        ("T1105", "T1197"),
        "Bitsadmin was used to transfer a file, abusing the BITS service for download or persistence.",
        "Identify the source/destination URLs and saved file, check BITS jobs, and restrict BITS transfer job creation by non-admin users.",
    ),
    _p(
        "shell_download_pipe",
        "Shell download piped to interpreter",
        r"\b(?:curl|wget)\b.{0,300}?https?://.{0,300}?\|\s*(?:sh|bash|zsh|python[23]?|perl)\b",
        "critical",
        "high",
        "execution",
        ("T1059.004", "T1105"),
        "A remote script was downloaded and piped directly into a shell/interpreter, indicating remote code execution staging.",
        "Isolate the host, recover the fetched URL/payload from memory or proxy logs, and review subsequent process activity.",
    ),
    _p(
        "lolbin_remote_payload",
        "LOLBin executing a remote or scriptlet payload",
        r"\b(?:mshta|regsvr32|rundll32|installutil|msbuild|msxsl|forfiles|pcalua)(?:\.exe)?\b.{0,300}?(?:https?://|javascript:|comscriptlet|\.sct\b|\.hta\b|scrobj\.dll[^\r\n]{0,60}?/i:)",
        "high",
        "high",
        "execution",
        ("T1218", "T1105"),
        "A signed Windows binary (LOLBin) was invoked with a remote URL or scriptlet, consistent with proxy execution.",
        "Block the remote URL, inspect the scriptlet/payload referenced, and restrict the abused binary with AppLocker/WDAC.",
    ),
    _p(
        "credential_dumping",
        "Credential dumping activity",
        r"(?:mimikatz|sekurlsa|lsadump|procdump(?:64)?(?:\.exe)?[^\r\n]{0,120}?(?:lsass|8644)|comsvcs\.dll[^\r\n]{0,120}?minidump|ntdsutil(?:\.exe)?[^\r\n]{0,120}?(?:ifm|ac\s+i\s+ntds)|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)|esentutl(?:\.exe)?[^\r\n]{0,120}?ntds)",
        "critical",
        "high",
        "credential_access",
        ("T1003", "T1003.001", "T1003.003"),
        "Command line content matches credential dumping tooling (LSASS memory, SAM/SYSTEM/SECURITY hive copies or NTDS.dit extraction).",
        "Treat credentials on the host as compromised, reset privileged credentials, preserve the dump artifact and check for follow-on lateral movement.",
    ),
    _p(
        "shadow_copy_deletion",
        "Shadow copies or backup catalog deleted",
        r"(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete\s+(?:catalog|systemstatebackup)|bcdedit(?:\.exe)?[^\r\n]{0,80}?(?:recoveryenabled\s+no|ignoreallfailures)|fsutil\s+usn\s+deletejournal)",
        "critical",
        "high",
        "impact",
        ("T1490", "T1562.001"),
        "Backup/shadow-copy or recovery configuration was tampered with, a strong precursor to ransomware deployment or anti-forensics.",
        "Check for ransomware staging and additional hosts, verify backup integrity, and preserve the event evidence immediately.",
    ),
    _p(
        "audit_tamper",
        "Audit logging or Defender tampering",
        r"(?:wevtutil(?:\.exe)?\s+(?:cl|clear-log)|clear-eventlog|remove-eventlog|set-mppreference[^\r\n]{0,160}?disable|add-mppreference[^\r\n]{0,160}?exclusion)",
        "high",
        "high",
        "defense_evasion",
        ("T1070.001", "T1562.001", "T1562.006"),
        "Command line attempts to clear Windows event logs, disable Microsoft Defender or add an exclusion.",
        "Investigate the actor account, check event log gaps, re-enable protections and review excluded paths.",
    ),
    _p(
        "registry_run_persistence",
        "Registry Run key persistence",
        r"reg(?:\.exe)?\s+add\s+[^\r\n]{0,120}?\\(?:currentversion\\run(?:once)?|winlogon|policies\\explorer\\run)\b",
        "high",
        "high",
        "persistence",
        ("T1547.001",),
        "A registry autostart key (Run/RunOnce/Winlogon) was modified from the command line.",
        "Extract and inspect the value data, remove unauthorized autostart entries and identify the dropped payload.",
    ),
    _p(
        "service_creation_cmd",
        "Service creation via command line",
        r"\b(?:sc(?:\.exe)?\s+create\s+\S+|new-service\b[^\r\n]{0,200}?-binarymodulename)",
        "high",
        "high",
        "persistence",
        ("T1543.003",),
        "A Windows service was created, a common mechanism for persistence and privileged code execution.",
        "Inspect the service binary path and signer, confirm whether it is authorized and remove it if not.",
    ),
    _p(
        "scheduled_task_cmd",
        "Scheduled task created from command line",
        r"\b(?:schtasks(?:\.exe)?\s+/(?:create|change)\b|register-scheduledtask\b)",
        "medium",
        "medium",
        "persistence",
        ("T1053.005",),
        "A scheduled task was created or modified. Scheduled tasks are frequently used for persistence or recurring execution.",
        "Review the task action, trigger, run-as account and binary; confirm it is expected.",
    ),
    _p(
        "local_account_change",
        "Local account or admin group modification",
        r"\bnet(?:\.exe)?\s+(?:user\s+\S+\s+(?:/add|/active:yes|/comment)|localgroup\s+(?:administrators|remote\s+desktop\s+users)\s+\S+\s+/add)",
        "high",
        "high",
        "persistence",
        ("T1136.001", "T1098"),
        "A local user account was created/enabled or added to a privileged local group from the command line.",
        "Verify whether the account change was authorized, review subsequent logons from the new account and disable it if rogue.",
    ),
    _p(
        "lateral_movement_cmd",
        "Lateral movement tooling or remote execution",
        r"\b(?:psexec(?:64)?(?:\.exe)?|wmic(?:\.exe)?\s+/node:|winrs(?:\.exe)?\s+-r:|enter-pssession\b|invoke-command\b[^\r\n]{0,120}?-computername|schtasks(?:\.exe)?[^\r\n]{0,120}?/s\s+\S+)",
        "high",
        "medium",
        "lateral_movement",
        ("T1021.002", "T1047", "T1021.006"),
        "Remote execution or lateral movement tooling was invoked from the command line.",
        "Identify source/destination hosts, correlate authentication events on the target and determine whether the activity was authorized.",
    ),
    _p(
        "remote_access_tool",
        "Remote access or tunnelling tool",
        r"\b(?:anydesk|teamviewer|ngrok|frpc?|chisel|plink|ncat|socat|remcos|njrat|quasarrat|ammyy|screenconnect|connectwise|rustdesk|ultraviewer)(?:\.exe)?\b",
        "medium",
        "medium",
        "command_and_control",
        ("T1219", "T1572"),
        "A remote-access, tunnelling or RAT-associated tool name was observed. Legitimate remote-support tools can trigger this rule.",
        "Correlate with user authorization and network connections; confirm installed binaries and signer.",
    ),
    _p(
        "linux_reverse_shell",
        "Linux reverse shell one-liner",
        r"(?:bash\s+-i\s+>&\s*/dev/tcp/|nc(?:\.exe)?\s+-e\s+/bin/(?:ba)?sh|mkfifo\s+/tmp/|python[23]?\s+-c\s+[^\r\n]{0,200}?socket[^\r\n]{0,200}?connect|/dev/tcp/\d{1,3}\.)",
        "critical",
        "high",
        "execution",
        ("T1059.004", "T1071.001"),
        "A reverse-shell pattern targeting a shell over TCP was detected.",
        "Isolate the host, capture volatile state, identify the remote endpoint and kill the responsible process tree.",
    ),
    _p(
        "discovery_burst",
        "Host/domain discovery commands",
        r"\b(?:whoami(?:\.exe)?\s*/all|nltest(?:\.exe)?\s+/(?:dclist|domain_trusts|dnsdomain)|net(?:\.exe)?\s+group\s+\"?domain admins\"?|net(?:\.exe)?\s+view|systeminfo|qwinsta|adfind(?:\.exe)?\s+|bloodhound)",
        "low",
        "medium",
        "discovery",
        ("T1087", "T1082", "T1018"),
        "Discovery commands commonly used during post-exploitation were executed.",
        "Correlate these commands with logon/session context and later activity to distinguish administrative scripts from intruder reconnaissance.",
    ),
)

PATTERN_BY_ID = {p.id: p for p in PATTERNS}


def match_patterns(text: str | None, ids: tuple[str, ...] | None = None) -> list[SuspiciousPattern]:
    """Return every pattern whose regex matches *text* (at most one match per pattern)."""
    if not text:
        return []
    out: list[SuspiciousPattern] = []
    haystack = str(text)
    if len(haystack) > 400_000:
        haystack = haystack[:400_000]
    for pat in PATTERNS:
        if ids is not None and pat.id not in ids:
            continue
        if pat.regex.search(haystack):
            out.append(pat)
    return out
