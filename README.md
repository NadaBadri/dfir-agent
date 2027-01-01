# dfir-agent

**AI-assisted Digital Forensics & Incident Response agent for Windows event logs, memory images and disk images.**

`dfir-agent` turns raw evidence — `.evtx`, `.raw`/`.mem`, `.E01`/`.dd` — into an evidence-cited
investigation: a normalized SQLite case database, deterministic detection findings, extracted
high-value files, a unified timeline, ATT&CK mapping, and a professional report co-written by a
tool-using **DeepSeek V4.1 Flash** analyst.

It is built for real incident-response triage on Linux, not a mock: the parsers are `python-evtx`,
Volatility 3, The Sleuth Kit, `libewf`/`pyewf` and `regipy`; every claim made by the LLM is gated
against an actual row in the case database.

```
 Evidence                          Deterministic pipeline                         AI analyst
 ─────────                         ──────────────────────                         ──────────
 .evtx  ──┐                        python-evtx → EVTX records                  ┌─ DeepSeek V4.1 Flash
 .raw   ──┼── SHA-256 + intake ──▶ Volatility 3 + strings → processes,        │  (tool calling, OpenAI-
 .mem   ──┤   (read-only)          connections, malfind, services, IOCs       │   compatible gateway)
 .E01   ──┤                        Sleuth Kit + pyewf → partitions, files,     │
 .dd    ──┘                        extracted hives/logs/webshells, registry   │  case_overview / search_*
                                   ▼                                             │  query_sql / lookup_entity
                              detect rules ──▶ findings (evidence-gated) ──────┤  add_finding / update_finding
                                   ▼                                             │  run_volatility_plugin
                              SQLite case.db + unified timeline ────────────────┘  read_extracted_file
                                   ▼
                    report.md (narrative + deterministic appendices)
                    findings.json · iocs.json · timeline.csv · case_manifest.json
```

---

## Features

- **Local web interface (`dfir-agent serve`)** — dark forensic dashboard in the browser: case list, guided new-case flow with evidence path browser, live analysis log, KPI overview, findings triage (confirm / dismiss with reason / reopen), EVTX search + event detail, timeline, memory (processes/connections/malfind/services/string hits), disk files with extracted-file preview, registry values, IOCs with contexts, report viewer/printer/downloads, and an Ask-AI chat tab. Loopback-only by default; no auth.
- **EVTX (`.evtx`)** — full record parsing (System + EventData + UserData), timeline entries, IOC extraction, 15+ Windows event rules (logon anomalies, brute force/spraying, account/group changes, service installs including PsExec, scheduled tasks, Defender, Sysmon LSASS/remote-thread, Kerberoasting, suspicious command patterns).
- **Memory (`.raw`/`.mem`)** — Volatility 3 with OS auto-detection and `quick` / `standard` / `full` profiles; normalized processes, network connections, malfind, services, scheduled tasks and Bash history; pslist/psscan hidden-process comparison; GNU `strings` IOC + suspicious-command fallback; read-only follow-up Volatility plugins via the analyst tool loop.
- **Disk (`.E01`/`.dd`, plus raw `.raw` with `--kind disk`)** — modern EWF support via `pyewf` (split segments, EWF v2), partition/filesystem discovery with Sleuth Kit, full bodyfile listing (including deleted entries), targeted high-value extraction (EVTX, registry hives, web shells, cron/systemd/startup/authorized_keys persistence, temp scripts/executables, credentials/configs), content pattern scanning, registry analysis with `regipy`, and **recursive EVTX parsing** of extracted logs (deduplicated against standalone evidence).
- **Cross-artifact correlation** — the same IP/domain/hash/indicator seen across separate evidence items becomes a finding; shared suspicious command patterns are merged across EVTX, memory processes, memory strings, extracted disk files and registry values.
- **Evidence-reference gate** — findings can only cite rows that exist (`evtx:12`, `process:4`, `conn:9`, `malfind:2`, `service:5`, `strhit:3`, `disk:22`, `reg:7`, `ioc:11`, `tool:8`, `evidence:1`). The LLM cannot save a finding with invented refs; `update_finding` dismissal requires a reason and is kept in the audit trail.
- **Real LLM tool loop** — DeepSeek V4.1 Flash reviews the deterministic register, queries the case through 17 read-only/pivoting tools, confirms/dismisses/adds findings, and writes the narrative report. Works automatically with the **OpenCode API credential** already on this machine; no key is copied into any output. Without a key (or with `--no-llm`) a complete deterministic report is still produced.
- **Chain-of-custody exports** — original evidence is read-only; SHA-256 hashes, parser coverage, tool runs, LLM usage/cost, `case_manifest.json`, `findings.json`, `iocs.json`, `timeline.csv`, `logs/agent_transcript.json`.
- **OpenCode integration** — ships an OpenCode skill (`SKILL.md`) and subagent (`agents/dfir.md`), registered globally by `install.sh`.

---

## Install

Requirements: Linux x86-64, Python ≥ 3.10, internet access for dependencies. Disk/memory tooling uses
Sleuth Kit (`mmls`, `fsstat`, `fls`, `icat`), GNU `strings`; both are commonly preinstalled on Kali/Ubuntu
(`apt install sleuthkit binutils`). Everything Python-side is installed into a project-local `.venv`.

```bash
cd /home/nada/dfir-agent
bash install.sh
```

`install.sh`:

1. creates `.venv` and installs `python-evtx`, `lxml`, `volatility3`, `libewf-python`, `regipy`, `pytest` and the `dfir-agent` package;
2. links `~/.local/bin/dfir-agent` → `.venv/bin/dfir-agent`;
3. registers the OpenCode skill (`~/.config/opencode/skills/dfir-agent/SKILL.md`) and subagent (`~/.config/opencode/agents/dfir.md`);
4. runs `dfir-agent doctor`.

Use `bash install.sh --no-skill` to skip OpenCode registration, or `bash install.sh --uninstall` to
remove the CLI link and skill/agent files (cases and `.venv` are kept). The installer never stores an
API key.

Manual run without the global wrapper:

```bash
/home/nada/dfir-agent/.venv/bin/dfir-agent --version
```

---

## Quick start

```bash
# 1) Check everything, including the DeepSeek V4.1 Flash connection
dfir-agent doctor --check-api

# 2) Full investigation (parsers + rules + DeepSeek analyst + report)
dfir-agent analyze evidence.evtx memory.raw disk.E01 \
  --case-dir cases/incident-001 --case "Incident 001"

# 3) Deterministic only — no LLM call, no API key needed
dfir-agent analyze evidence.evtx disk.dd --case-dir cases/incident-002 --no-llm

# 4) .raw file that is actually a raw disk/volume (by default .raw is memory)
dfir-agent analyze disk.raw --kind disk --case-dir cases/incident-003

# 5) Follow-up question against an analyzed case
dfir-agent ask cases/incident-001 "Which external IPs appear in both EVTX and memory? Cite evidence."

# 6) Inspect / regenerate
dfir-agent status cases/incident-001 --json
dfir-agent report cases/incident-001                 # rebuild report + exports from case.db
dfir-agent report cases/incident-001 --deterministic # drop AI narrative, deterministic report only
dfir-agent tools                                      # tools exposed to the LLM analyst

# 7) Launch the web interface → open http://localhost:8765 in your browser
dfir-agent serve
```

`analyze` prints progress and a compact summary to stdout/stderr. On the included test fixtures it
typically takes ~10–30 s deterministically and ~2–5 minutes with the LLM analyst (default 32 steps,
a few cents on DeepSeek Flash). All original evidence stays untouched.

---

## Web interface (dashboard)

```bash
dfir-agent serve
# → http://localhost:8765   (WSL2 forwards localhost to Windows automatically)
```

Options: `serve [--host 127.0.0.1] [--port 8765] [--cases-dir DIR] [--open] [--quiet] [--allow-remote]`.
The server binds loopback only by default and has **no authentication**; `--allow-remote` is required to bind a
non-loopback address (not recommended on shared networks). Stop with `Ctrl+C`.

| Screenshot | What it shows |
|---|---|
| ![Overview](docs/screenshots/overview.png) | Case overview — KPI cards, priority findings, evidence/parser status, AI usage, top IOCs, recent timeline |
| ![Findings](docs/screenshots/findings.png) | Findings register — filter by status/severity, expand for description/recommendation/resolved evidence refs, Confirm / Dismiss (reason required) / Reopen |
| ![New case](docs/screenshots/new-case.png) | New investigation — case name, LLM on/off, Volatility profile, max steps, evidence list with per-file kind override |
| ![Browse](docs/screenshots/new-case-browse.png) | Server-side evidence path browser — WSL paths and `/mnt/c`, `/mnt/d`… Windows drives; only supported evidence files are listed |
| ![Report](docs/screenshots/report.png) | Sanitized Markdown report viewer with print/PDF and export downloads |

What you can do in the UI:

- **Cases** — list cases from `~/.dfir-agent/cases` (or `--cases-dir`), open any existing case folder containing `case.db`, create a new case.
- **Evidence paths** — type or browse WSL paths; native Windows paths like `C:\Evidence\host.raw` are converted to `/mnt/c/...` automatically (the browser talks to the WSL server). Per-file kind override lets you mark a `.raw` file as **Disk** instead of Memory.
- **Live progress** — analysis runs as a background job; logs stream into the job console (parse steps, detections, every LLM step and tool call). On completion the case opens automatically.
- **Triage** — the same evidence-reference gate as the CLI/LLM applies: dismissing requires a reason, invalid evidence refs are rejected, reopened findings lose their stale close reason. Changes update counts and exports.
- **Explore** — Overview, Findings, Timeline, EVTX (search/filter + EventData/raw XML modal), Memory (processes/connections/malfind/services/string hits), Disk & Registry (filter files, preview extracted text/binary, inspect registry values), IOCs (filters, occurrence contexts), Report (print/download `report.md`, `findings.json`, `iocs.json`, manifest).
- **Ask AI** — follow-up questions against the current case via the DeepSeek analyst (enabled when the server sees an API key). Each question is independent and read-only; answers cite `F-N` findings and evidence refs.
- **Run / Re-run analysis** — from any case header, re-run detections and (optionally) the AI analyst on the existing database, e.g. after adding a key or changing the model.

Technical notes: the server uses Python's stdlib `ThreadingHTTPServer` (no Flask/FastAPI dependency); Markdown is rendered with Python-Markdown and sanitized with Bleach; mutating requests must be `application/json`; one background job runs at a time (another returns HTTP 409); case IDs are validated and external case folders are registered in `~/.dfir-agent/web_cases.json`; only files under a case's `artifacts/` can be previewed.

### Example output layout

```
cases/incident-001/
├── case.db                 # SQLite: evidence, evtx_records, memory_*, disk_*, registry_entries, iocs, findings, timeline, tool_runs, agent_steps
├── report.md               # Final report: AI narrative + deterministic appendices
├── agent_report.md         # Raw narrative from the LLM analyst (when run)
├── findings.json           # Structured validated findings register
├── iocs.json               # All indicators with occurrence samples
├── timeline.csv            # Unified timeline
├── case_manifest.json      # Chain-of-custody manifest: evidence hashes, outputs, config, agent usage
├── logs/
│   ├── agent_transcript.json
│   └── ask_*.json
└── artifacts/
    ├── disk/ev_<id>/p<partition>/<inode>_<name>   # extracted high-value files
    ├── disk/cache/                               # EWF→raw cache (removed after extraction by default)
    └── memory/ev_<id>/<plugin>.json              # full Volatility JSON outputs for parsed plugins
```

---

## API key & model configuration

Default analyst: **`deepseek-v4.1-flash`** on OpenCode's OpenAI-compatible inference gateway
(`https://opencode.ai/inference/openai/v1`), matching `opencode/deepseek-v4.1-flash` in this
environment. Any OpenAI-compatible endpoint/model can be selected with `DFIR_MODEL` / `DFIR_BASE_URL`
or `--model` / `--base-url`.

The API key is resolved at runtime in this order (never written to case files, reports, manifests,
transcripts or logs):

1. `DFIR_API_KEY` environment variable
2. `OPENCODE_API_KEY` environment variable
3. Active credential in the OpenCode store (`~/.local/share/opencode/opencode.db`, table `credential`,
   integration `opencode`) — **this is the default on this machine; the existing OpenCode API key is
   reused automatically without being copied anywhere**
4. `"api_key"` in `~/.config/dfir-agent/config.json`

```bash
# Typical: nothing to configure — the existing OpenCode key is picked up.
dfir-agent doctor --check-api

# Or use env / config explicitly:
export DFIR_API_KEY="..."
# ~/.config/dfir-agent/config.json
# { "api_key": "...", "model": "deepseek-v4.1-flash", "reasoning_effort": "high" }
```

**Privacy note:** when the LLM analyst is enabled, compact tool results (parsed event fields, process
command lines, extracted file text excerpts, IOC contexts) are sent to the configured LLM endpoint so
the model can reason about them. Raw images and binaries are never uploaded. Use `--no-llm` when
evidence must not leave the host.

See [`settings.example.env`](settings.example.env) for all tuning variables (`DFIR_VOL_PROFILE`,
`DFIR_MAX_STEPS`, timeouts, extraction budgets, …).

---

## What gets detected

Full rule reference with event IDs, logic, false-positive notes and ATT&CK mappings:
[`docs/DETECTIONS.md`](docs/DETECTIONS.md).

| Source | Highlights |
|---|---|
| EVTX | Audit log cleared (1102/104) · external RDP/network logons from public IPs (4624 types 3/8/9/10/11/12, correlated with 4672 privileges) · brute force (≥5 × 4625 / 10 min per user+IP, with success follow-up check) · password spraying (≥3 accounts / 15 min from one IP) · account/group changes (4720/4722/4724/4725/4726/4728/4732/4756/4738/4767/4740) · service installs (7045/4697, PsExec/known tooling & suspicious paths) · scheduled tasks (4698/4702) · Defender detections (1116/1117/1006) · Sysmon LSASS access (event 10) and CreateRemoteThread (event 8) · Kerberoasting heuristics (4769, RC4) |
| Content patterns (EVTX command lines, memory processes/strings, extracted files, registry values) | encoded/in-memory PowerShell · certutil/bitsadmin downloads · `curl … \| sh` · LOLBin remote payloads · credential dumping (mimikatz/procdump/comsvcs/reg save/NTDS) · shadow copy/backup deletion · audit/Defender tampering · registry Run-key persistence · service creation · scheduled tasks · local account/group changes · lateral movement tooling · remote access/tunnelling tools · Linux reverse shells · discovery bursts |
| Memory | malfind executable private memory by process · pslist/psscan-only process discrepancies (possible hidden/terminated processes) · known offensive tool names · execution from temp/user-writable paths · LOLBin/script-host or temp-path external connections · suspicious service binaries · raw-string hits + IOCs |
| Disk / registry | web shells (web-root script + code-execution primitives) · cron/systemd/startup/authorized_keys/shell-profile persistence with suspicious content · scripts/executables/binaries staged in temp/user-writable paths · credential material · Defender exclusions or disabled protection · suspicious Run/Winlogon/AppInit/Active Setup/service/LSA/Session Manager values · UserAssist/scheduled-task records (queryable) · EVTX parsed recursively |
| Correlation | same public indicator across ≥2 evidence items · suspicious command pattern merged across EVTX/memory/disk/registry with combined refs |

Rules produce **leads**, not verdicts. The LLM analyst (or a human) confirms or dismisses them with
reasons; the final report keeps a dismissed-findings audit trail and labels confidence/limitations.

---

## The analyst (DeepSeek V4.1 Flash tool loop)

After deterministic analysis the agent:

1. receives a compact **triage brief** (evidence status, counts, top event IDs, suspicious processes, malfind groups, public connections, extracted disk artifacts, IOCs, full rule-findings register, parser issues);
2. calls tools (multiple in parallel per step) to verify leads and hunt for missed activity:
   `case_overview`, `search_evtx`, `get_evtx_event`, `query_sql` (read-only SELECT, max 200 rows),
   `search_timeline`, `lookup_entity`, `search_memory_processes`, `list_memory_connections`,
   `list_malfind`, `search_disk_files`, `search_registry`, `get_iocs`, `get_findings`,
   `add_finding`, `update_finding`, `run_volatility_plugin`, `read_extracted_file`;
3. must cite valid evidence refs for any finding it adds; can confirm/dismiss/re-score/find-additional-evidence on existing findings; gets one forced final call if the step budget runs out;
4. writes the report (`# DFIR Investigation Report — <case>`, sections: Executive Summary; Scope, Evidence & Reliability; Attack Narrative & Timeline; Key Findings; MITRE ATT&CK Mapping; Recommendations; Evidence Gaps & Limitations);
5. `report.md` appends deterministic appendices for the validated register, IOCs, coverage diagnostics and methodology. If an AI section is missing, deterministic content is inserted for it.

**Prompt-injection resistance:** the system prompt and tool contract treat all evidence strings as
untrusted data; the agent has no shell tool, cannot modify evidence, `query_sql` is read-only with an
SQLite authorizer + 5 s progress timeout, and file reads are restricted to extracted files under the
case's `artifacts/` directory. This is defence in depth, not a guarantee — always review LLM output.

---

## OpenCode usage

The installer registers the skill globally. From OpenCode:

```bash
opencode run "Investigate /evidence/case01 — evtx, memory.raw and disk.E01. Use dfir-agent." --agent dfir
opencode run "Analyze /evidence/host.raw with the dfir-agent skill (deterministic only)."
```

As a subagent (`--agent dfir`), OpenCode's model orchestrates the CLI, monitors progress, reads
`report.md`, cross-checks findings with `dfir-agent ask <case> "…"`, and summarizes for you. You can
also bypass OpenCode's model orchestration and call the CLI directly — the standalone agent already
contains the DeepSeek tool loop.

`SKILL.md` contains the full skill instructions, schema cheat-sheet, false-positive hints and
configuration table.

---

## Supported artifacts & limits

| Artifact | Extension / signature | Notes |
|---|---|---|
| Windows Event Log | `.evtx` / `ElfFile\x00` | Malformed records are skipped and counted; raw XML capped at 256 KB per record. |
| Windows/Linux memory | `.raw`, `.mem`, `.vmem`, `.dmp`, `.lime`, `.pmem` | `.raw` defaults to memory; Linux/Windows auto-detect; Volatility 3 supports many but not all OS builds (e.g. XP `netscan`/`malfind` fail → recorded as gaps; pslist/cmdline still work). Symbols download on first use unless `DFIR_VOL_OFFLINE=1`. |
| EWF disk image | `.E01`, `.Ex01`, `.S01` (+ `.E02…` siblings) | Streamed through `pyewf` to a temporary raw cache (needs free disk ≈ image size), removed after extraction unless `DFIR_EWF_KEEP_CACHE=1`. Pass the first segment. |
| Raw disk / volume | `.dd`, `.img`, `.dsk`, `.raw` + `--kind disk` | Partitioned MBR/GPT images and whole-filesystem volumes; filesystem support via Sleuth Kit (ext2/3/4, NTFS, FAT, etc.). `.vhd/.vhdx/.vmdk/.qcow2` are classified for TSK but not converted. |
| Registry hives | inside disk images (or use `regipy` directly) | Targeted extraction: Run/RunOnce, Winlogon, AppInit, Active Setup, services, LSA, Session Manager, USBSTOR, Defender exclusions/config, UserAssist; also memory `scheduled_tasks`, `userassist`, `bash` records. Not a complete registry dump. |

**Limitations**

- Disk extraction is prioritized and budgeted (`DFIR_MAX_EXTRACT_BYTES`, per-file caps, 300 files); unextracted files remain in `disk_files`.
- Bodyfile timestamps come from Sleuth Kit; deleted-file recovery and timestamp semantics depend on filesystem.
- Memory IOC strings are noisy; the extractor uses the IANA TLD list, path masking and a conservative memory allowlist, but heuristic hits still need context.
- No live network/EDR/domain-controller/log collection. No Windows hibernation/pagefile conversion, no macOS memory, no browser-history parsing, no full registry diffing.
- Rules are heuristics calibrated for triage; legitimate admin activity and false positives are expected. `report.md` and `findings.json` state confidence and gaps.
- The LLM narrative can contain errors despite gating (it only prevents invented evidence references, not misinterpretation). Analyst review is required before action.

---

## Development & tests

```bash
cd /home/nada/dfir-agent
.venv/bin/python -m pytest -q          # 42 tests: parsers, detection rules, tool gate, agent loop, CLI, web UI/API, exports
.venv/bin/dfir-agent doctor             # modules, binaries, key source
.venv/bin/dfir-agent doctor --check-api # adds a minimal real LLM request
```

Test fixtures in `tests/fixtures/` include a real 2,261-record `security.evtx`, a 10 MB ext4 disk image and a split EWF set (`image-split.E01/E02`) from the plaso test corpus, a `NTUSER.DAT` from the regipy test corpus, and a compressed `SYSTEM` hive. Synthetic test images are generated with `mkfs.ext4` to exercise web-shell, cron, authorized_keys, deleted-file, registry and recursive-EVTX paths. A 511 MB M57 Windows XP memory image (`pat-2009-12-05.winddramimage`) was used during development to validate Volatility 3 (`pslist`/`cmdline` on XP; expected plugin gaps documented).

Repository layout:

```
dfir_agent/
  cli.py            # analyze / ask / status / report / doctor / tools
  pipeline.py       # intake → parse → detect → agent → report
  intake.py         # evidence classification, hashing, chain-of-custody metadata
  db.py             # SQLite schema + evidence-reference validator
  parsers/
    evtx_parser.py  memory_parser.py  disk_parser.py  registry_parser.py
  analysis/
    event_semantics.py  suspicious.py  ioc.py  detections.py
  tools.py          # LLM tool registry + evidence gate + read-only SQL
  llm.py            # DeepSeek/OpenAI-compatible client (retries, error handling)
  agent.py          # tool loop, transcripts, token/cost accounting, Q&A
  prompts.py        # system prompts + deterministic triage brief
  report.py         # narrative assembly + appendices + exports/manifest
  web_server.py     # local HTTP server + JSON API + background jobs (stdlib, Markdown+Bleach)
  web/              # single-page dashboard: index.html, static/app.js, static/style.css
  config.py         # key discovery (OpenCode store/env/config) + settings
  data/tlds.txt     # IANA root-zone TLD list (for IOC validation)
```

Docs: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/DETECTIONS.md`](docs/DETECTIONS.md) · [`SKILL.md`](SKILL.md) · [`AGENTS.md`](AGENTS.md).

---

## Legal & responsible use

Use `dfir-agent` only on evidence you are authorized to examine, following your organization's
evidence-handling and privacy policies. It is an investigative aid, not a substitute for validated
forensic methodology, expert review, or legal advice. The LLM analyst sends evidence excerpts to the
configured model provider unless `--no-llm` is used. See [`DISCLAIMER.md`](DISCLAIMER.md).

## Credits

- [python-evtx](https://github.com/williballenthin/python-evtx) — EVTX parsing
- [Volatility 3](https://github.com/volatilityfoundation/volatility3) — memory forensics
- [The Sleuth Kit](https://www.sleuthkit.org/) — filesystem/disk analysis
- [libewf / libewf-python](https://github.com/libyal/libewf) — EWF/E01 support
- [regipy](https://github.com/mkorman90/regipy) — registry hive parsing
- IANA TLD list — domain validation
- [Python-Markdown](https://python-markdown.github.io/) + [Bleach](https://github.com/mozilla/bleach) — sanitized report/finding Markdown rendering
- Test fixtures: plaso project (Apache-2.0 test data), python-evtx test data, regipy test data

License: MIT (see [`LICENSE`](LICENSE)).
