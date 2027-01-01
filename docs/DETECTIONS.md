# Detection rules

All detections are deterministic and implemented in
[`dfir_agent/analysis/detections.py`](../dfir_agent/analysis/detections.py) and
[`dfir_agent/analysis/suspicious.py`](../dfir_agent/analysis/suspicious.py). Every finding cites
specific rows (`evtx:12`, `process:3`, `disk:22`, …) and is stored with `source=rule`. The LLM analyst
can confirm, dismiss (with reason), re-score or enrich them; dismissed findings remain in the audit
trail.

Severity is triage impact; confidence is how strongly the evidence supports the finding. All rules are
heuristics and should be validated by an analyst.

## EVTX rules

| Rule ID | Trigger | Severity / confidence | ATT&CK | Notes / false positives |
|---|---|---|---|---|
| `evtx_audit_log_cleared` | Any 1102 or System 104 event | high / high | T1070.001 | Clearing is intentional; check who/what cleared the log and gaps in EventRecordID. |
| `evtx_external_logon` | 4624 with logon type 3/8/9/10/11/12 from a globally routable IP; grouped by (user, IP, type); 4672 with matching `TargetLogonId` correlated and raises non-RDP to high | RDP high, others medium (high if 4672 matched) / medium | T1078, T1021(.001) | VPN/cloud egress can look external. Machine accounts ending `$` can appear. Verify against trusted egress ranges. |
| `evtx_brute_force` | For each (user, IP): ≥5 × 4625 within any 10-minute window | high if ≥10 failures or a matching 4624 within the next hour, else medium / high with success or ≥10, else medium | T1110, T1110.001 | Distributed low-and-slow attempts evade windows; lockouts without 4625 won't show. |
| `evtx_password_spray` | For each IP: ≥3 distinct target users and ≥5 × 4625 within any 15-minute window | high if ≥5 users else medium / medium (≥5 users) else low | T1110.003 | NAT/proxy/VPN concentrators may appear as one IP; correlates with user enumeration. |
| `evtx_account_change` | Grouped events: 4720 (created, high), 4722 (enabled, high), 4724 (password reset, medium), 4725 disabled, 4726 deleted (high), 4728/4732/4756 group membership (high), 4738 changed (medium), 4767 unlocked (low), 4740 lockout (info) | per event | T1136.001, T1098, T1078.002 | Setup scripts create/enable accounts legitimately. 4738 frequently records no-op attribute writes; verify OldUacValue/NewUacValue. Member SIDs are resolved from 4720 events when `MemberName` is `-`. |
| `evtx_service_install` | 7045 (and 4697) grouped by service name + image; flags known lateral/remote tools (PsExec, PAExec, RemCom, Cobalt Strike service, VNC, ScreenConnect, AnyDesk, TeamViewer, Ammyy, ngrok, etc.), temp/user-writable paths, script hosts/LOLBins, root-drive or UNC paths, script extensions, pattern matches | high / high when flagged; else medium / low | T1543.003 (+ T1021.002/T1569.002 for known tools) | Third-party installers legitimately create services; unflagged standard paths stay medium/low. |
| `evtx_scheduled_task` | 4698/4702 grouped by task URI/name; flags encoded PowerShell/LOLBins/temp paths/URLs in task XML or pattern matches | high / high if suspicious else medium / low | T1053.005 | Software updaters create tasks; review action, author, trigger. |
| `evtx_defender_detection` | 1116/1117/1006 grouped by threat + path; "Severe" → critical | critical/high / high | T1204, T1105 | Defender can detect its own test files or quarantined tools; pivot to host telemetry. |
| `evtx_sysmon_lsass_access` | Sysmon event 10 targeting `lsass.exe` with high-risk GrantedAccess (`0x1010, 0x1410, 0x1438, 0x143a, 0x1fffff, 0x1f1fff, 0x1f2fff, 0x40, 0x1000`), or non-trusted source path; grouped by source image + access | high / medium | T1003.001 | EDR/AV/backup agents read LSASS legitimately. |
| `evtx_sysmon_remote_thread` | Sysmon event 8; grouped by source + target image | high / medium | T1055 | Security products/debuggers also use remote threads. |
| `evtx_kerberoasting` | ≥3 × 4769 with `TicketEncryptionType 0x17` (RC4) for the same non-machine, non-krbtgt user across ≥2 services | medium / low | T1558.003 | Older systems/legacy apps may request RC4. |

## Cross-artifact content patterns (`rule_id = suspicious:<pattern_id>`)

Text from EVTX 4688/1/4104/4103, memory process command lines, memory string hits, extracted disk files
(`flags_json` pattern tags) and autostart registry values is matched against the patterns below.
Matches for the same pattern are merged into **one finding** whose evidence refs span all sources; if
the pattern was found in ≥2 source families, a medium confidence is upgraded to high.

| Pattern ID | Title | Severity / confidence | ATT&CK | Examples / notes |
|---|---|---|---|---|
| `encoded_powershell` | Encoded or in-memory PowerShell execution | high / high | T1059.001, T1027 | `powershell -enc`, `-EncodedCommand`, `FromBase64String`, `DownloadString`, `IEX`, `Net.WebClient`, `hidden -enc`. |
| `certutil_download` | Certutil used for download or decode | high / high | T1105, T1140 | `certutil -urlcache/-verifyctl/-split` with URL. |
| `bitsadmin_download` | Bitsadmin used for file transfer | high / high | T1105, T1197 | `/transfer`, `/addfile`, URL. |
| `shell_download_pipe` | Shell download piped to interpreter | critical / high | T1059.004, T1105 | `curl/wget URL \| sh/bash/python/perl`. |
| `lolbin_remote_payload` | LOLBin executing a remote or scriptlet payload | high / high | T1218, T1105 | `mshta/regsvr32/rundll32/installutil/msbuild/msxsl/forfiles/pcalua` with URL, `javascript:`, `.sct`, `.hta`, `comscriptlet`, or `scrobj.dll … /i:` (plain COM registration is not flagged). |
| `credential_dumping` | Credential dumping activity | critical / high | T1003, T1003.001, T1003.003 | mimikatz, sekurlsa, lsadump, procdump+lsass, comsvcs mini dump, ntdsutil ifm, reg save hklm\sam/system/security, esentutl ntds. A lone memory string still has critical rule severity; the LLM analyst may downgrade if unsupported. |
| `shadow_copy_deletion` | Shadow copies or backup catalog deleted | critical / high | T1490, T1562.001 | vssadmin delete shadows, wmic shadowcopy delete, wbadmin delete, bcdedit recoveryenabled no, fsutil usn deletejournal. |
| `audit_tamper` | Audit logging or Defender tampering | high / high | T1070.001, T1562.001, T1562.006 | wevtutil cl, Clear-EventLog, Set-MpPreference -Disable*, Add-MpPreference -Exclusion*. |
| `registry_run_persistence` | Registry Run key persistence | high / high | T1547.001 | `reg add …\CurrentVersion\Run*|Winlogon|Policies\Explorer\Run`. |
| `service_creation_cmd` | Service creation via command line | high / high | T1543.003 | `sc create`, `New-Service -BinaryModuleName`. |
| `scheduled_task_cmd` | Scheduled task created from command line | medium / medium | T1053.005 | `schtasks /create|/change`, `Register-ScheduledTask`. |
| `local_account_change` | Local account or admin group modification | high / high | T1136.001, T1098 | `net user X /add|/active:yes`, `net localgroup administrators X /add`. |
| `lateral_movement_cmd` | Lateral movement tooling or remote execution | high / medium | T1021.002, T1047, T1021.006 | psexec, wmic /node:, winrs -r:, Enter-PSSession, Invoke-Command -ComputerName, schtasks /s. |
| `remote_access_tool` | Remote access or tunnelling tool | medium / medium | T1219, T1572 | AnyDesk, TeamViewer, ngrok, frpc, chisel, plink, ncat, socat, Remcos, njRAT, Quasar, Ammyy, ScreenConnect, RustDesk, UltraViewer. |
| `linux_reverse_shell` | Linux reverse shell one-liner | critical / high | T1059.004, T1071.001 | `/dev/tcp`, `nc -e /bin/sh`, `mkfifo /tmp/`, python socket connect. |
| `discovery_burst` | Host/domain discovery commands | low / medium | T1087, T1082, T1018 | whoami /all, nltest /dclist, net group "domain admins", net view, systeminfo, qwinsta, AdFind, BloodHound. |

## Memory rules

| Rule ID | Logic | Severity / confidence | ATT&CK | Notes |
|---|---|---|---|---|
| `memory_malfind` | Group malfind hits by process+PID; RWX/writecopy protection raises severity | high if RWX, else medium / medium | T1055, T1027.002 | JIT engines, packed legitimate software, AV and browsers can trigger malfind. Pair with command line, signer and network. |
| `memory_hidden_process` | Any psscan-only rows (present in psscan, absent from pslist) | medium / low | T1014, T1055 | Pool scanning recovers terminated processes; psscan-only is not proof of a rootkit. Check creation time overlaps incident window. |
| `memory_known_tool` | Process name in known offensive tooling list (mimikatz, procdump, psexec, nc, lazagne, rubeus, sharphound, winpeas, linpeas, rclone, …) | high / medium | T1003, T1588.002 | Names can be renamed/spoofed; verify binary. |
| `memory_temp_execution` | Process path/cmdline executes from Temp, AppData\Local\Temp, Users\Public, ProgramData, Windows\Temp, Downloads, /tmp, /dev/shm (when no command pattern already explains it) | medium / medium | T1204, T1036 | Installers/updaters sometimes run from temp. |
| `memory_external_connection` | netscan/sockstat connection to a globally routable IP where process is a LOLBin/script host, already flagged suspicious, or remote port is in the suspicious set (4444, 4445, 5555, 6667, 8888, 9001, 9050, 1080, 1337, 31337, 12345, 5432, 6379, 27017, 445, 135, 139, 5985, 5986, 23, 21); grouped by process + remote + port | high for LOLBin/suspicious port, else medium / medium | T1071, T1571 | Browsers and normal apps are not flagged unless their process is already suspicious. |
| `memory_suspicious_service` | Service binary in temp/user-writable dir, script host/LOLBin, or pattern match | high / medium | T1543.003 | Service paths in Program Files are not auto-flagged. |

## Disk & registry rules

| Rule ID | Logic | Severity / confidence | ATT&CK | Notes |
|---|---|---|---|---|
| `disk_webshell` | Web-root script containing code-execution/obfuscation primitives (`eval`, `base64_decode`, `shell_exec`, `system($_…)`, `passthru`, `popen`, `proc_open`, `cmd.exe /c`, `powershell -enc`, `Request.Form`, `WScript.Shell`, `FromBase64String`) | high / medium | T1505.003, T1059 | Obfuscated legitimate PHP can look similar; correlate web logs. |
| `disk_web_root_scripts` | Other scripts under web roots (no content primitive matched) | low / low | T1505.003 | Informational list of recent/deleted web files to review. |
| `disk_persistence_file` | Persistence-category file with flags: cron/systemd/startup/profile/authorized_keys content pattern (`pattern:*` / `suspicious_persistence_content`), SSH public key line (`ssh_key_added`); grouped per file | high / high or medium | T1098.004, T1053.003, T1543.002, T1547.001, T1546.004 | Unflagged files in these locations are extracted but not turned into findings. |
| `disk_suspicious_script` | Script (ps1/vbs/js/bat/cmd/hta/sh/py/pl/rb/cgi etc.) in temp/user-writable path | high if content pattern else medium / high if pattern else medium | pattern-dependent or T1105 | |
| `disk_executable_suspicious` | Executable/DLL/ELF in temp/user-writable path | high if content pattern matched (e.g. reverse shell string), else medium / same | T1105 | |
| `disk_credential_material` | Extracted `kdbx`, `wallet.dat`, keys/certs, etc. in scanned scope | high / medium | T1552 | |
| `disk_archive_suspicious` | Archive staged in temp/user-writable path | high / medium | T1105 | Not unpacked. |
| `registry_run_key` | Run/RunOnce/RunOnceEx/Explorer Run values whose data invokes script hosts/LOLBins or temp/user-writable paths | high / medium | T1547.001 | Benign Run entries (e.g. Sidebar) are extracted but not flagged. |
| `registry_winlogon` | Non-standard Userinit/Shell/Taskman/AppSetup values | high / medium | T1547.004 | |
| `registry_appinit` | AppInit_DLLs configured or LoadAppInit_DLLs enabled | high / medium | T1546.010 | |
| `registry_active_setup` | StubPath with URLs, temp paths, script hosts/LOLBins or executable/script extensions | high / medium | T1547.014 | |
| `registry_defender_exclusion` | Any Defender exclusion path/extension/process/temp path value | medium / medium | T1562.001 | May be legitimate IT policy. |
| `registry_defender_config` | DisableRealtimeMonitoring/BehaviorMonitoring/IOAVProtection/Antispyware/ScriptScanning enabled | high / high | T1562.001 | |
| `registry_service` | Service ImagePath in temp/user-writable paths, LOLBin/script host, script extension, or suspicious pattern | high / medium | T1543.003 | Standard Program Files/System32 services (hundreds in a normal SYSTEM hive) are extracted but not flagged. |
| `registry_session_manager` | Non-default BootExecute or suspicious PendingFileRenameOperations | medium / high | T1546, T1036 | Routine Windows updates use PendingFileRenameOperations with system paths; flagged only for suspicious paths/patterns. |
| `registry_lsa` | Security/Authentication Packages containing unrecognised package names | high / high | T1556 | |
| `ioc_cross_source` | Public non-common IOC (ipv4/domain/url/md5/sha1/sha256) with occurrences in ≥2 distinct evidence items | high for hashes, medium for network indicators / medium | T1071 for network | Cross-artifact corroboration is a lead, not proof: shared infra/domains could belong to a common third party. |

## IOC extraction noise controls

- Domains are validated against the bundled IANA root-zone TLD list; common file extensions (`.exe`,
  `.dll`, `.ps1`, …) and common vendor domains are filtered/excluded from public IOC views. Real TLDs
  that collide with file extensions (`.com`, `.zip`, `.mov`, `.sh`, `.py`, …) remain valid domain TLDs.
- Windows/Unix/registry paths are masked before network/hash scanning so `C:\Windows\Microsoft.NET\…`
  does not yield a domain `microsoft.net` and 32-hex filename fragments do not become fake hashes.
- Raw memory-string extraction uses a conservative TLD allowlist, skips MD5/SHA-1 noise, caps unique
  strings-derived IOCs, and requires path context for hashes. Hashes from EVTX/disk/suspicious hits are
  still captured.
- Private/local IPs, common vendor domains and raw paths are stored in `iocs.json` with flags but are
  excluded from "public indicator" tables in the report.
