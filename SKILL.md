---
name: dfir-agent
version: 1.1.0
description: >-
  Digital Forensics & Incident Response (DFIR) agent for Windows Event Logs (.evtx),
  memory images (.raw/.mem) and disk images (.E01/.dd). Runs a deterministic forensic
  pipeline (python-evtx, Volatility 3, Sleuth Kit + pyewf, regipy, IOC extraction,
  cross-artifact detection rules) followed by an evidence-gated DeepSeek V4.1 Flash
  tool-calling analyst and produces an evidence-cited report, findings register,
  IOC export and unified timeline. Includes a local web dashboard (`dfir-agent serve`)
  for creating cases, live logs, triage, evidence exploration, report viewing and Ask-AI.
license: MIT
compatibility: opencode
metadata:
  audience: dfir-analysts,incident-responders,security-engineers
  categories: "dfir,forensics,incident-response,malware-analysis,evtx,memory,disk"
---

# dfir-agent — Digital Forensics & Incident Response Agent

Use this skill whenever the user asks you to investigate forensic evidence, triage an
incident from Windows event logs, analyze a memory dump or disk image, build an incident
timeline, or produce a DFIR report.

## Capabilities (what the tool actually does)

| Evidence | Extensions | Processing |
|---|---|---|
| Windows Event Logs | `.evtx` | `python-evtx` + `lxml` → normalized records (timestamp, channel, event ID, computer, user, provider, EventData/UserData) → timeline + IOCs + 15+ EVTX detection rules. Extracted `.evtx` inside disk images is parsed recursively. |
| Memory images | `.raw`, `.mem`, `.vmem`, `.dmp`, `.lime`, `.pmem` | Volatility 3 auto-detects Windows/Linux; profile `quick`/`standard`/`full` (pslist, psscan, cmdline, netscan, malfind, svcscan, scheduled tasks, extra plugins). Normalizes processes, connections, malfind, services, registry artifacts. GNU `strings` scan adds IOCs + suspicious command-line hits as fallback/enrichment. |
| Disk images | `.E01`/`.Ex01`/`.S01` (EWF), `.dd`/`.img` (raw), `.vhd/.vhdx/.vmdk/.qcow2` via TSK | `pyewf` streams EWF→raw cache (modern libewf; cache removed after extraction); Sleuth Kit `mmls`/`fsstat`/`fls`/`icat`; parses partition tables and filesystems, lists files/deleted entries, extracts high-value files (registry hives, EVTX, web shells, cron/systemd/startup persistence, SSH keys, temp scripts/executables, sensitive/credential files), checks content for suspicious patterns, parses registry with `regipy` (Run keys, Winlogon, AppInit, Active Setup, services, LSA, Session Manager, USBSTOR, Defender exclusions/config, UserAssist), and ingests extracted EVTX. |
| Raw disk passed as `.raw` | `.raw` | Treated as memory by default; pass `--kind disk` to force disk parsing (in the web UI, set that file's kind to Disk). |
| Local web dashboard | `dfir-agent serve` | Browser UI at `http://localhost:8765`: cases, new-case form + path browser, live analysis logs, findings triage, timeline, EVTX, memory, disk/registry + extracted file preview, IOCs, report viewer/print/download, Ask-AI. Loopback-only by default, no auth. |

All evidence is opened **read-only**; every artifact is SHA-256 hashed into a chain-of-custody
manifest. A case lives in one directory with `case.db` (SQLite), derived `artifacts/`, `logs/`,
`report.md`, `findings.json`, `iocs.json`, `timeline.csv`, `case_manifest.json`.

## When to use

- "Analyze this `.evtx` / `.mem` / `.raw` / `.E01` / `.dd` file."
- "What happened on this host? Build a timeline / find persistence / find IOCs."
- "Correlate the event logs with memory and disk artifacts."
- "Triage this incident and write a report with ATT&CK mapping."

Before starting, confirm the user is authorized to examine the evidence (usually implicit for
incident response, but state the scope in the report).

## Quick start

```bash
# Preferred: global CLI (installed by install.sh)
dfir-agent doctor --check-api
dfir-agent analyze evidence.evtx memory.raw disk.E01 \
  --case-dir cases/incident-001 --case "Incident 001"

# Repo-local alternative if not on PATH:
/home/nada/dfir-agent/.venv/bin/dfir-agent analyze ... --case-dir ...

# Deterministic / offline (no LLM call):
dfir-agent analyze evidence.evtx disk.dd --case-dir cases/incident-002 --no-llm

# Raw disk image with .raw extension:
dfir-agent analyze disk.raw --kind disk --case-dir cases/incident-003

# Follow-up pivot on an analyzed case:
dfir-agent ask cases/incident-001 "Which external IPs appear in both EVTX and memory? Cite evidence."

# Status / report / regenerate:
dfir-agent status cases/incident-001 --json
dfir-agent report cases/incident-001
dfir-agent report cases/incident-001 --deterministic

# Web dashboard (open http://localhost:8765; WSL2 forwards localhost to Windows):
dfir-agent serve
dfir-agent serve --port 8765 --cases-dir ~/dfir-cases
```

Exit codes: `0` report/case produced (even with agent errors or partial parser coverage), `1` fatal
error/ask failure, `2` bad CLI usage or missing case. `dfir-agent serve` blocks until Ctrl+C (exit 0),
returns 2 for invalid bind options, 1 if the port cannot be opened.

## Web interface (`dfir-agent serve`)

Use when the user wants a GUI/dashboard instead of the CLI or OpenCode chat. Start it in a long-running
terminal (in WSL: `cd ~/dfir-agent && .venv/bin/dfir-agent serve` or `dfir-agent serve`), then open
`http://localhost:8765` in the browser (Windows browser works via WSL2 localhost forwarding; WSL IP also works).
Do not try to drive the web server from a short-lived bash call and expect it to stay up — use a persistent
terminal/background service or ask the user to run it.

- **Cases / New case**: list cases from `~/.dfir-agent/cases` (or `--cases-dir`), open any existing case folder
  containing `case.db`, or create a case. The evidence browser lists WSL dirs and supported files (`.evtx`,
  `.mem`, `.raw`, `.dd`, `.img`, `.E01`, …); shortcuts include Home, `/mnt/c`, `/mnt/d`, `/mnt/e`, cases dir.
  Typed Windows paths (`C:\Evidence\x.raw`) are auto-converted to `/mnt/c/Evidence/x.raw`. Per-file kind
  allows marking `.raw` as Disk. Analysis runs as a background job; one job at a time (another → HTTP 409).
- **Case tabs**: Overview (KPIs, priority findings, evidence/parser status, AI usage, top IOCs, recent timeline),
  Findings (filter + expand, Confirm / Dismiss with required reason / Reopen via `PATCH .../findings/<id>`),
  Timeline, EVTX (search/filter + EventData/raw XML modal), Memory (processes/connections/malfind/services/string
  hits; public-only connections filter), Disk & Registry (filters, extracted-file preview, registry value modal),
  IOCs (filters + occurrence contexts), Report (sanitized Markdown, print/PDF, downloads), Ask AI (follow-up
  questions through the same `ask_question` loop when an API key is configured).
- **Re-run analysis**: case header button re-runs detections and optionally the LLM on the existing database
  (does not re-parse evidence).
- **HTTP API** (JSON): `GET /api/health`, `GET/POST /api/cases`, `POST /api/cases/open`, `GET /api/browse?path=`,
  `GET /api/jobs/<id>?since=N`, `GET /api/cases/<id>`, `GET /api/cases/<id>/findings`,
  `PATCH /api/cases/<id>/findings/<fid>`, `.../timeline`, `.../events[?event_id=&channel=&q=]`, `.../events/<eid>`,
  `.../memory?table=processes|connections|malfind|services|strings`, `.../disk?tab=files|registry`,
  `.../disk/files/<fid>/preview`, `.../iocs`, `.../report`, `.../report/download`, `.../export/<file>`,
  `POST .../ask`, `POST .../analyze`. Mutating calls require `Content-Type: application/json`. Markdown is
  sanitized through Python-Markdown + Bleach before reaching the browser.
- **Security/ops**: binds `127.0.0.1:8765` by default, no authentication. Non-loopback binding is refused unless
  `--allow-remote` is passed. `--port 0` picks a free port. External case folders are registered in
  `~/.dfir-agent/web_cases.json`. Only extracted files inside a case's `artifacts/` can be previewed. API keys
  are never sent to the browser (`/api/health` only reports configured/source). For Windows users, run the server
  inside WSL and open `http://localhost:8765` on Windows; if localhost forwarding is unavailable, use the WSL IP
  and `--host 0.0.0.0 --allow-remote` only on a trusted network.

## LLM / API key behaviour

- Default model: `deepseek-v4.1-flash` via `https://opencode.ai/inference/openai/v1`
  (OpenAI-compatible). Override with `--model`, `--base-url`, `DFIR_MODEL`, `DFIR_BASE_URL`.
- Key resolution (never stored in outputs/logs): `DFIR_API_KEY` → `OPENCODE_API_KEY` → active
  credential in `~/.local/share/opencode/opencode.db` (integration `opencode`) →
  `api_key` in `~/.config/dfir-agent/config.json`.
- If no key is available, `analyze` automatically falls back to deterministic mode (same as
  `--no-llm`): rule-based findings + appendix-rich report, no AI narrative.
- Typical run: 10–35 tool-calling steps (default max 32, `--max-steps`), cost on the order of
  cents for DeepSeek Flash; the agent transcript + token/cost totals are saved under `logs/`.
- Privacy: tool results (parsed event data, command lines, extracted file excerpts, IOC contexts)
  are sent to the configured LLM endpoint. Do not use a third-party endpoint for data that may not
  leave your environment; use `--no-llm` for a fully local deterministic pass.

## Agent workflow (what `analyze` does)

1. **Intake** – classify each file (extension + magic: EVTX `ElfFile`, EWF `EVF\x09\x0d\x0a\xff\x00`), SHA-256, register evidence.
2. **Parse** – EVTX / memory / disk parsers persist normalized tables; failures become explicit
   `tool_runs` warnings (coverage gaps), not silent omissions.
3. **Detect** – deterministic rules create evidence-cited findings (`source=rule`). Key rules:
   audit log cleared (1102/104), external RDP/network logons from public IPs (4624 types 3/8/9/10/11/12, 4672 correlation), brute force (≥5×4625/10 min per user+IP) & password spraying (≥3 users/15 min per IP), account/group changes (4720/4722/4724/4726/4728/4732/4756/…), service installs incl. PsExec detection (7045/4697), scheduled tasks (4698/4702), Defender detections (1116/1117), Sysmon LSASS access (10) & remote threads (8), Kerberoasting (4769 RC4), cross-artifact suspicious command/content patterns (encoded PowerShell, certutil/bitsadmin download, curl|sh, reverse shells, credential dumping, shadow copy deletion, audit tampering, Run-key persistence, scheduled tasks, lateral movement, remote-access tools, discovery), memory malfind, pslist/psscan-only hidden candidates, known tooling names, suspicious temp-dir execution, suspicious external connections, suspicious service binaries, web shells, persistence files, suspicious scripts/executables, registry persistence/Defender exclusions/service paths, cross-evidence IOC correlation.
4. **LLM analyst (DeepSeek V4.1 Flash tool loop)** – receives a compact triage brief, validates/
   dismisses/confirms/enriches rule findings, pivots across tables, adds new findings only with
   validated evidence refs, then writes the narrative report. Evidence-reference gate: every ref
   (`evtx:12`, `process:4`, `conn:9`, `malfind:2`, `service:5`, `strhit:3`, `disk:22`, `reg:7`,
   `ioc:11`, `tool:8`, `evidence:1`) is checked against the database before storage.
5. **Report** – AI narrative (if available) + deterministic Appendix A (validated findings register
   with resolved evidence snippets), Appendix B (IOCs), Appendix C (evidence/coverage diagnostics),
   Appendix D (methodology & limitations). Missing AI sections are auto-filled with deterministic
   content. No narrative → full deterministic report.

## Tools available to the standalone LLM analyst

`case_overview`, `search_evtx`, `get_evtx_event`, `query_sql` (read-only SELECT/WITH on SQLite,
max 200 rows), `search_timeline`, `lookup_entity`, `search_memory_processes`,
`list_memory_connections`, `list_malfind`, `search_disk_files`, `search_registry`, `get_iocs`,
`get_findings`, `add_finding`, `update_finding`, `run_volatility_plugin` (read-only follow-up
Volatility plugins from an allowlist), `read_extracted_file` (safe text preview of extracted
files only). `dfir-agent tools --json` prints the JSON schemas.

## Database tables (for `query_sql` / `dfir-agent ask`)

- `evtx_records(id,evidence_id,source_file,timestamp,channel,event_id,computer,user_name,record_id,level,provider,summary,data_json,raw_xml)`
- `memory_processes(id,evidence_id,pid,ppid,name,path,cmdline,threads,handles,session_id,wow64,create_time,exit_time,source,suspicious,suspicious_reason)` (`source` = pslist|psscan|cmdline)
- `memory_connections(id,evidence_id,pid,process,proto,local_addr,local_port,remote_addr,remote_port,state,created)`
- `memory_malfind(id,evidence_id,pid,process,start_vpn,end_vpn,protection,commit_charge,hexdump_preview,disassembly_preview,notes)`
- `memory_services(id,evidence_id,pid,name,display_name,state,service_type,binary)`
- `memory_string_hits(id,evidence_id,pattern_id,offset,text)`
- `disk_partitions(id,evidence_id,partition_index,slot,start_sector,length_sectors,description,fs_type,fs_offset_sectors)`
- `disk_files(id,evidence_id,partition_id,fs_offset,inode,path,name,size,mode,is_dir,deleted,uid,gid,atime,mtime,ctime,crtime,category,extracted_path,sha256,flags_json)`
- `registry_entries(id,evidence_id,hive,hive_path,key_path,value_name,value_data,value_type,category)`
- `iocs(id,type,value,normalized,is_public,is_common,first_seen,last_seen,occurrence_count)`, `ioc_occurrences(ioc_id,evidence_id,source,ref_table,ref_id,context,seen_at)`
- `findings(id,rule_id,entity_key,title,description,severity,confidence,category,evidence_refs_json,mitre_json,recommendation,status,source,close_reason)`
- `timeline(id,ts,source,kind,summary,entity,ref_table,ref_id,evidence_id)`, `evidence(...)`, `tool_runs(...)`, `agent_steps(...)`

## Interpreting the outputs (when acting as the OpenCode-facing agent)

1. Read `<case>/report.md`. Check the "Scope, Evidence & Reliability" and "Evidence Gaps &
   Limitations" sections BEFORE trusting conclusions: failed Volatility plugins, missing symbols,
   truncated disk listings or deduplicated EVTX files materially change confidence.
2. Verify high-severity findings by their evidence refs (`evtx:ID`, `disk:ID`, …). The standalone
   agent may re-score rule findings (e.g. dismiss no-op 4738 account-change events, downgrade a
   single mimikatz string when no execution context exists). Treat open rule findings not yet
   triaged as leads, not confirmed conclusions.
3. Use `findings.json` for structured results, `iocs.json` for indicators (public non-common ones
   first), `timeline.csv` for the unified chronology, `case_manifest.json` for hashes/parser
   coverage/agent usage. `logs/agent_transcript.json` contains the full tool-call audit trail.
4. Common false positives: no-op account-change events (4738 old UAC == new UAC), Windows
   installer/setup bursts, third-party services in Program Files (only temp/LOLBin/known-tool paths
   are auto-flagged), packed/JIT private executable memory in malfind, routine LOLBin registration
   commands (`rundll32 scrobj.dll`), and strings-only hits in memory with no process context.
5. In your reply to the user, cite finding IDs (`F-N`) and evidence refs; separate **confirmed**
   (artifact content directly verified) from **suspected** (heuristic/uncorroborated) and state what
   could not be determined from the available evidence.

## Supported extensions & edge cases

- `.E01/.Ex01/.S01` split sets: pass the `.E01` segment; sibling `.E02…` segments are auto-discovered
  by `pyewf.glob`. Passing a secondary segment errors with guidance.
- `.raw`: memory by default. If it is a raw disk/volume, pass `--kind disk` (applies to all evidence
  in that invocation; run separate commands to mix kinds when using `--kind`).
- Directories passed to `analyze` are expanded to top-level files (hidden files and EWF sidecars skipped).
- Re-running `analyze` on an existing `--case-dir` with no new evidence re-runs detections +
  [LLM] analysis/report (use `dfir-agent report` to rebuild reports without re-running the LLM).
- If TSK tools (`mmls`, `fsstat`, `fls`, `icat`) or `vol`/`strings` are missing, `dfir-agent doctor`
  reports it; the corresponding artifact gets an explicit parser warning instead of silent loss.
- Volatility 3 symbol tables are downloaded on first use into the installed package's `symbols/`
  cache (network needed, unless `DFIR_VOL_OFFLINE=1` and symbols are already cached).
- Memory images can be very large; `strings` scans stream with a wall-clock timeout
  (`DFIR_MEM_STRINGS_TIMEOUT`, default 240s) and cap IOC noise. EVTX parsing is ~3 ms/record.

## Configuration (environment)

| Variable | Default | Purpose |
|---|---|---|
| `DFIR_API_KEY` / `OPENCODE_API_KEY` | auto (OpenCode store) | LLM API key |
| `DFIR_MODEL` | `deepseek-v4.1-flash` | chat model |
| `DFIR_BASE_URL` | `https://opencode.ai/inference/openai/v1` | OpenAI-compatible endpoint |
| `DFIR_REASONING_EFFORT` | `high` | low/medium/high/max |
| `DFIR_MAX_STEPS` | `32` | agent tool-loop step budget |
| `DFIR_MAX_TOKENS` | `8000` | per-call completion budget |
| `DFIR_TIMEOUT` | `300` | LLM HTTP timeout (seconds) |
| `DFIR_VOL_PROFILE` | `standard` | quick / standard / full |
| `DFIR_VOL_TIMEOUT` | `240` | per-plugin Volatility timeout (seconds) |
| `DFIR_VOL_OFFLINE` | `0` | pass `--offline` to Volatility (requires cached symbols) |
| `DFIR_EWF_KEEP_CACHE` | `0` | keep decompressed EWF raw cache (default deletes after extraction) |
| `DFIR_MAX_DISK_FILES` | `250000` | filesystem entry cap |
| `DFIR_MAX_EXTRACT_BYTES` | `536870912` | extraction byte budget (512 MB) |
| `DFIR_MAX_STRING_BYTES` | `0` | limit `strings` scan to first N bytes (0 = whole image) |
| `DFIR_MEM_STRINGS_TIMEOUT` | `240` | strings scan wall-clock timeout |
| `DFIR_HOME` | `~/.dfir-agent` | default location for auto-named cases |

`~/.config/dfir-agent/config.json` may set any of the config fields (`api_key`, `model`,
`base_url`, `max_steps`, `vol_profile`, …); environment variables win. Never commit keys.

## Limitations (state these when reporting)

- Rules and LLM narrative are decision support, not ground truth; validate before containment or
  external actions.
- Disk extraction is targeted (budgeted); not every file is extracted or content-scanned.
- Disk bodyfile timestamps come from TSK; deleted-file extraction may fail or recover partial data;
  timestamp anomalies (e.g. identical mtimes across an image) are flagged by the analyst.
- Memory Volatility coverage depends on the OS build, plugin support, and symbol availability;
  psscan-only processes may simply be terminated processes, not hidden malware.
- Registry parsing is targeted (autostart, services, LSA, USBSTOR, Defender, UserAssist), not a
  complete registry forensics suite. Browser/SQLite artifacts are categorized but not parsed.
- No network/host telemetry (EDR, proxy, DNS, firewall, domain controller) is queried; the case
  database only contains what was supplied.
- The web interface has no login/authentication and is intended for loopback use on your own machine; jobs live
  in server memory (restarting `serve` loses live job logs, not cases). Evidence is referenced by path on the
  WSL/Linux server (with a server-side browser and per-file kind override), not uploaded through the browser, so
  multi-GB images are not copied over HTTP.
- External tool outputs (Volatility/TSK) are trusted parsers; verify versions for court use.
