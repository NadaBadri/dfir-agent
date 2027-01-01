"""Windows event semantics: names, summary lines, field extraction."""
from __future__ import annotations

import re
from typing import Any

from ..utils import truncate

EVENT_NAMES: dict[int, str] = {
    # Security
    1100: "Event logging service shut down",
    1102: "Audit log cleared",
    4608: "Windows starting up",
    4624: "Successful logon",
    4625: "Failed logon",
    4634: "Logoff",
    4647: "User initiated logoff",
    4648: "Logon using explicit credentials",
    4656: "Handle to object requested",
    4657: "Registry value modified",
    4661: "Handle to object requested",
    4663: "Object access attempt",
    4672: "Special privileges assigned",
    4673: "Privileged service called",
    4688: "Process created",
    4689: "Process exited",
    4697: "Service installed",
    4698: "Scheduled task created",
    4699: "Scheduled task deleted",
    4700: "Scheduled task enabled",
    4701: "Scheduled task disabled",
    4702: "Scheduled task updated",
    4719: "Audit policy changed",
    4720: "User account created",
    4722: "User account enabled",
    4723: "Password change attempted",
    4724: "Password reset attempted",
    4725: "User account disabled",
    4726: "User account deleted",
    4728: "Member added to global group",
    4732: "Member added to local group",
    4738: "User account changed",
    4739: "Domain policy changed",
    4740: "User account locked out",
    4756: "Member added to universal group",
    4767: "User account unlocked",
    4768: "Kerberos TGT requested",
    4769: "Kerberos service ticket requested",
    4770: "Kerberos service ticket renewed",
    4771: "Kerberos pre-authentication failed",
    4776: "NTLM credential validation",
    4798: "User local group membership enumerated",
    4799: "Security-enabled local group membership enumerated",
    4902: "Per-user audit policy created",
    4904: "Security event source registered",
    4905: "Security event source unregistered",
    4946: "Firewall rule added",
    4947: "Firewall rule modified",
    4948: "Firewall rule deleted",
    4950: "Firewall setting changed",
    5024: "Windows Firewall service started",
    5025: "Windows Firewall service stopped",
    5033: "Windows Firewall driver started",
    5140: "Network share accessed",
    5145: "Network share object checked",
    5156: "Connection permitted by WFP",
    5157: "Connection blocked by WFP",
    5379: "Credential Manager credentials read",
    5857: "WMI provider started",
    5861: "WMI provider started",
    # System
    104: "System log cleared",
    7034: "Service crashed unexpectedly",
    7035: "Service control request sent",
    7036: "Service state changed",
    7040: "Service start type changed",
    7045: "Service installed (System log)",
    6005: "Event log service started",
    6006: "Event log service stopped",
    6008: "Unexpected shutdown",
    6013: "System uptime",
    # PowerShell
    400: "PowerShell engine started",
    403: "PowerShell engine stopped",
    600: "PowerShell provider started",
    4103: "PowerShell module logging",
    4104: "PowerShell script block logging",
    # Sysmon
    1: "Sysmon: process created",
    2: "Sysmon: file creation time changed",
    3: "Sysmon: network connection",
    4: "Sysmon: service state changed",
    5: "Sysmon: process terminated",
    6: "Sysmon: driver loaded",
    7: "Sysmon: image loaded",
    8: "Sysmon: CreateRemoteThread",
    9: "Sysmon: RawAccessRead",
    10: "Sysmon: ProcessAccess",
    11: "Sysmon: FileCreate",
    12: "Sysmon: RegistryEvent create/delete",
    13: "Sysmon: RegistryEvent set",
    14: "Sysmon: RegistryEvent rename",
    15: "Sysmon: FileCreateStreamHash",
    16: "Sysmon: Sysmon config change",
    17: "Sysmon: PipeEvent created",
    18: "Sysmon: PipeEvent connected",
    19: "Sysmon: WmiEvent filter",
    20: "Sysmon: WmiEvent consumer",
    21: "Sysmon: WmiEvent consumer-to-filter",
    22: "Sysmon: DNS query",
    23: "Sysmon: FileDelete archived",
    24: "Sysmon: clipboard changed",
    25: "Sysmon: ProcessTampering",
    26: "Sysmon: FileDeleteDetected",
    27: "Sysmon: FileBlockExecutable",
    28: "Sysmon: FileBlockShredding",
    # Defender
    1006: "Defender malware detected",
    1116: "Defender malware detected",
    1117: "Defender malware action taken",
    5001: "Defender real-time protection disabled",
    5007: "Defender configuration changed",
    5010: "Defender scanning disabled",
    5012: "Defender scanning disabled",
    # Task Scheduler
    106: "Scheduled task created",
    200: "Scheduled task action started",
    201: "Scheduled task action completed",
    # WMI
    5858: "WMI activity",
    5860: "WMI provider started",
}

LOGON_TYPES = {
    "0": "System",
    "2": "Interactive",
    "3": "Network",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials",
    "10": "RemoteInteractive (RDP)",
    "11": "CachedInteractive",
    "12": "CachedRemoteInteractive",
    "13": "CachedUnlock",
}


def _clean(value: Any) -> str:
    if value is None:
        return ""
    s = str(value).strip()
    if s in {"-", "%%1793", "%%1794", "S-1-0-0"}:
        return ""
    return s


def extract_user(data: dict[str, Any], channel: str | None = None, event_id: int | None = None) -> str | None:
    if not isinstance(data, dict):
        return None
    # Sysmon often puts DOMAIN\\user directly; Windows Security uses separate fields.
    for key in ("TargetUserName", "UserName", "User", "SubjectUserName", "AccountName"):
        val = _clean(data.get(key))
        if val and val not in {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"}:
            domain = _clean(data.get("TargetDomainName") or data.get("SubjectDomainName") or "")
            if key in {"TargetUserName", "SubjectUserName", "UserName", "User"} and domain and "\\" not in val and "@" not in val:
                return val
            return val.split("\\")[-1] if key == "User" and "\\" in val else val
    return None


def extract_ip(data: dict[str, Any]) -> str | None:
    if not isinstance(data, dict):
        return None
    for key in ("IpAddress", "SourceIp", "SourceAddress", "ClientAddress", "DestinationIp", "RemoteIP", "Address"):
        val = _clean(data.get(key))
        if val and val not in {"-", "::", "::1", "127.0.0.1", "0.0.0.0", "localhost", "LOCAL"}:
            if val.lower().startswith("::ffff:"):
                val = val[7:]
            return val
    return None


def _fmt_logon_type(value: Any) -> str:
    v = _clean(value)
    if not v:
        return ""
    return f"{v} ({LOGON_TYPES.get(v, 'Unknown')})"


def summarize_event(event_id: int | None, channel: str | None, data: dict[str, Any] | None) -> str:
    """Human-readable one-line summary used for timelines, search and prompts."""
    name = EVENT_NAMES.get(int(event_id)) if event_id is not None else None
    d = data or {}
    eid = int(event_id) if event_id is not None else None

    if eid == 4624:
        return (
            f"Successful logon: user={_clean(d.get('TargetUserName')) or '?'} "
            f"type={_fmt_logon_type(d.get('LogonType')) or '?'} "
            f"from={_clean(d.get('IpAddress')) or '-'} "
            f"workstation={_clean(d.get('WorkstationName')) or '-'} "
            f"process={_clean(d.get('ProcessName')) or '-'}"
        ).strip()
    if eid == 4625:
        return (
            f"Failed logon: user={_clean(d.get('TargetUserName')) or '?'} "
            f"type={_fmt_logon_type(d.get('LogonType')) or '?'} "
            f"from={_clean(d.get('IpAddress')) or '-'} "
            f"workstation={_clean(d.get('WorkstationName')) or '-'} "
            f"status={_clean(d.get('SubStatus')) or '-'} "
            f"process={_clean(d.get('ProcessName')) or '-'}"
        ).strip()
    if eid in (4688, 1):
        proc = _clean(d.get("NewProcessName") or d.get("Image") or "?")
        cmd = _clean(d.get("CommandLine")) or _clean(d.get("ProcessCommandLine"))
        parent = _clean(d.get("ParentProcessName") or d.get("ParentImage"))
        user = _clean(d.get("User") or d.get("SubjectUserName"))
        bits = [f"Process created: {proc}"]
        if cmd:
            bits.append(f"cmd={truncate(cmd, 260)}")
        if parent:
            bits.append(f"parent={parent}")
        if user:
            bits.append(f"user={user}")
        return " ".join(bits)
    if eid == 7045 or eid == 4697:
        return (
            f"Service installed: name={_clean(d.get('ServiceName')) or '?'} "
            f"image={_clean(d.get('ImagePath')) or _clean(d.get('ServiceFileName')) or '?'} "
            f"start={_clean(d.get('StartType')) or '-'} "
            f"account={_clean(d.get('AccountName')) or _clean(d.get('ServiceAccount')) or '-'} "
            f"service_type={_clean(d.get('ServiceType')) or '-'}"
        ).strip()
    if eid in (1102, 104):
        who = _clean(d.get("SubjectUserName")) or "?"
        return f"Audit log cleared: by={who} domain={_clean(d.get('SubjectDomainName')) or '-'} logon_id={_clean(d.get('SubjectLogonId')) or '-'}"
    if eid == 4720:
        return f"User account created: {_clean(d.get('TargetUserName')) or '?'} by={_clean(d.get('SubjectUserName')) or '?'}"
    if eid in (4722, 4724, 4725, 4726, 4738, 4767):
        return f"{name}: target={_clean(d.get('TargetUserName')) or '?'} by={_clean(d.get('SubjectUserName')) or '?'}"
    if eid in (4728, 4732, 4756):
        raw_member = _clean(d.get("MemberName"))
        if raw_member.lower() in {"none", "n/a", "-", "unknown"}:
            raw_member = ""
        member = raw_member or _clean(d.get("MemberSid")) or "?"
        group = _clean(d.get("TargetUserName")) or "?"
        if group.lower() == "none":
            group = _clean(d.get("TargetSid")) or "unknown group"
        return f"{name}: member={member} group={group} by={_clean(d.get('SubjectUserName')) or '?'}"
    if eid == 4648:
        return (
            f"Explicit credentials used: user={_clean(d.get('SubjectUserName')) or '?'} "
            f"target={_clean(d.get('TargetUserName')) or '?'}@{_clean(d.get('TargetServerName')) or '?'} "
            f"process={_clean(d.get('ProcessName')) or '?'}"
        )
    if eid == 4672:
        return (
            f"Special privileges assigned: user={_clean(d.get('SubjectUserName')) or '?'} "
            f"logon_id={_clean(d.get('SubjectLogonId')) or '-'} "
            f"privileges={truncate(' '.join(_clean(d.get('PrivilegeList')).split()), 120)}"
        ).strip()
    if eid in (4698, 4699, 4700, 4701, 4702):
        task = _clean(d.get("TaskName")) or truncate(d.get("TaskContent") or "", 80)
        user = _clean(d.get("SubjectUserName")) or _clean(d.get("UserName"))
        return f"{name}: task={task or '?'} user={user or '?'} content={truncate(d.get('TaskContent') or '', 300)}".strip()
    if eid in (4104, 4103):
        return f"{name}: script={truncate(_clean(d.get('ScriptBlockText') or d.get('Message') or ''), 500)}"
    if eid == 3:
        return (
            f"Sysmon network connection: {_clean(d.get('Image')) or '?'} "
            f"-> {_clean(d.get('DestinationIp')) or '?'}:{_clean(d.get('DestinationPort')) or '?'} "
            f"proto={_clean(d.get('Protocol')) or '?'} user={_clean(d.get('User')) or '?'}"
        )
    if eid == 10:
        return (
            f"Sysmon ProcessAccess: {_clean(d.get('SourceImage')) or '?'} -> "
            f"{_clean(d.get('TargetImage')) or '?'} access={_clean(d.get('GrantedAccess')) or '?'} "
            f"caller={_clean(d.get('CallerImage')) or '-'}"
        )
    if eid == 8:
        return (
            f"Sysmon CreateRemoteThread: {_clean(d.get('SourceImage')) or '?'} -> "
            f"{_clean(d.get('TargetImage')) or '?'} start={_clean(d.get('StartAddress')) or '?'}"
        )
    if eid == 11:
        return (
            f"Sysmon FileCreate: {_clean(d.get('Image')) or '?'} -> "
            f"{_clean(d.get('TargetFilename')) or '?'}"
        )
    if eid == 22:
        return (
            f"Sysmon DNS query: {_clean(d.get('Image')) or '?'} queried "
            f"{_clean(d.get('QueryName')) or '?'} status={_clean(d.get('QueryStatus')) or '-'}"
        )
    if eid == 13:
        return (
            f"Sysmon registry set: {_clean(d.get('Image')) or '?'} -> "
            f"{_clean(d.get('TargetObject')) or '?'} = {truncate(_clean(d.get('Details')), 160)}"
        )
    if eid in (1116, 1117, 1006):
        return (
            f"{name}: threat={_clean(d.get('ThreatName') or d.get('Threat Name')) or '?'} "
            f"severity={_clean(d.get('Severity') or d.get('Severity Name')) or '?'} "
            f"path={_clean(d.get('Path') or d.get('Path Name')) or '?'} "
            f"action={_clean(d.get('Action') or d.get('Action Name')) or '-'}"
        )
    if eid in (4768, 4769, 4770, 4771):
        return (
            f"{name}: target={_clean(d.get('TargetUserName')) or '?'} "
            f"service={_clean(d.get('ServiceName')) or '-'} "
            f"ip={_clean(d.get('IpAddress')) or '-'} "
            f"status={_clean(d.get('Status') or d.get('FailureCode')) or '-'} "
            f"enctype={_clean(d.get('TicketEncryptionType')) or '-'}"
        )
    if eid in (5140, 5145):
        return (
            f"{name}: share={_clean(d.get('ShareName')) or '?'} "
            f"path={_clean(d.get('RelativeTargetName')) or _clean(d.get('ShareLocalPath')) or '-'} "
            f"user={_clean(d.get('SubjectUserName')) or '?'} from={_clean(d.get('IpAddress')) or '-'}"
        )
    # Generic fallback
    kv = []
    for key, val in d.items():
        if val in (None, "", "-"):
            continue
        kv.append(f"{key}={truncate(val, 90)}")
        if len(kv) >= 6:
            break
    prefix = f"{name} (event {eid})" if name else (f"Event {eid}" if eid is not None else "Event")
    return prefix + (": " + " ".join(kv) if kv else "")


def extract_commandline(data: dict[str, Any]) -> str:
    if not isinstance(data, dict):
        return ""
    return str(data.get("CommandLine") or data.get("ProcessCommandLine") or data.get("ScriptBlockText") or data.get("Payload") or "")


def extract_process_name(data: dict[str, Any]) -> str:
    if not isinstance(data, dict):
        return ""
    return str(data.get("NewProcessName") or data.get("Image") or data.get("ProcessName") or data.get("SourceImage") or "")


def event_name(event_id: int | None) -> str:
    if event_id is None:
        return "Event"
    return EVENT_NAMES.get(int(event_id), f"Event {int(event_id)}")


def flatten_event_data(data: dict[str, Any]) -> str:
    """Flatten nested EventData/UserData into a searchable text blob."""
    if not isinstance(data, dict):
        return str(data)
    parts: list[str] = []
    for key, val in data.items():
        if isinstance(val, (dict, list)):
            parts.append(f"{key}={flatten_event_data(val)}")
        else:
            parts.append(f"{key}={val}")
    return " ".join(parts)


def is_public_ip_text(value: str | None) -> bool:
    if not value:
        return False
    return not bool(re.match(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.0\.0\.0|::1?$|-|localhost)", value.strip(), re.I))
