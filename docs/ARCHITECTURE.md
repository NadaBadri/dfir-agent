# Architecture

`dfir-agent` is a Python 3.10+ package (`dfir_agent/`) driven by a CLI (`dfir-agent`) and exposed to
OpenCode via a skill and subagent. It deliberately separates **deterministic evidence processing**
from **LLM reasoning**: every fact stored by the parsers/rules lives in SQLite with a stable row ID,
and the LLM can only reason over tool results and cite those IDs.

```
                    ┌───────────────────────────── dfir-agent analyze ─────────────────────────────┐
 evidence paths ──▶ │ intake.classify_file / sha256 → evidence table (read-only originals)            │
                    │        │                                                                       │
                    │        ├─ .evtx ──▶ evtx_parser (python-evtx + lxml)                           │
                    │        ├─ .raw/.mem ──▶ memory_parser (Volatility 3 + strings fallback)        │
                    │        └─ .E01/.dd ──▶ disk_parser (pyewf → TSK fls/icat → registry_parser,    │
                    │                                      extracted EVTX → evtx_parser)              │
                    │        ▼                                                                       │
                    │   SQLite case.db: normalized rows + timeline + iocs + tool_runs                │
                    │        ▼                                                                       │
                    │   analysis/detections.py: deterministic rules → findings (evidence gated)      │
                    │        ▼                                                                       │
                    │   agent.run_agent (optional): DeepSeek V4.1 Flash tool loop                    │
                    │        │   tools.py: 17 tools, add/update finding gate, read-only SQL          │
                    │        ▼                                                                       │
                    │   report.assemble_and_write_report: narrative + appendices + exports/manifest  │
                    └───────────────────────────────────────────────────────────────────────────────┘
```

## 1. Intake & chain of custody (`intake.py`)

- `classify_file` combines extension and magic bytes: EVTX (`ElfFile\0`), EWF (`EVF\x09\x0d\x0a\xff\x00`),
  memory (`.raw/.mem/.vmem/.dmp/.lime/.pmem`), disk (`.dd/.img/.dsk/.vhd/.vhdx/.vmdk/.qcow2/.E01/.Ex01/.S01`).
  `.raw` is memory by default because the evidence classes in scope are `.raw/.mem` (memory) and
  `.dd/.E01` (disk); `--kind disk` forces raw disk parsing. Secondary EWF segments are rejected with
  guidance to pass the `.E01`.
- Each file is hashed (SHA-256, streamed) and registered in `evidence` with `UNIQUE(sha256, kind)` so
  re-running with the same evidence does not duplicate the artifact. Originals are never modified.
- `case_manifest.json` records evidence paths, hashes, sizes, parse status/warnings, config (redacted),
  output hashes (including `report.md`), and agent token/cost usage. `logs/agent_transcript.json`
  stores the complete message/tool-call transcript for audit.

## 2. Parsers (`dfir_agent/parsers/`)

### 2.1 EVTX (`evtx_parser.py`)
`python-evtx` renders each binary record to XML; `lxml` parses it once (with entity/network resolution
disabled). Normalized columns: `timestamp` (UTC ISO), `channel`, `event_id`, `computer`, `user_name`,
`record_id`, `level`, `provider`, `summary` (semantic one-liner from `analysis/event_semantics.py`),
`data_json` (EventData/UserData fields + `_system`), `raw_xml` (capped 256 KB). Every record creates a
`timeline` row and feeds `IOCIndex` (domains, URLs, IPs, hashes, paths, registry keys). Malformed
records are skipped and counted; a file with zero parsed records is marked failed.

### 2.2 Memory (`memory_parser.py`)
- OS detection: `banners.Banners` → OS guess; fallback to byte heuristics (`Windows NT` vs
  `Linux version`), then a `windows.info.Info` probe. Auto plugin sets:
  - Windows `quick`: info, pslist, cmdline, netscan, malfind.
  - Windows `standard`: + psscan, svcscan, scheduled_tasks.
  - Windows `full`: + dlllist, envars, registry.userassist.
  - Linux `quick`: pslist, sockstat, malfind. `standard`: + psscan, bash, envars, lsmod, mountinfo.
    `full`: + elfs, lsof.
- Each plugin executes via `vol -q -r json -f <image> [--offline] <plugin>` with a per-plugin timeout;
  JSON is parsed (TreeGrid `__children` flattened) and saved to `artifacts/memory/ev_<id>/<key>.json`.
  Every run (ok/error/timeout) is recorded in `tool_runs`; a successful plugin with zero rows is still
  `ok` (e.g. no malfind hits). Windows XP is a concrete example: `pslist`/`cmdline` work while
  `netscan`/`malfind` fail with unsupported-OS/VAD-depth errors — recorded as warnings, not fatal.
- Normalization:
  - `memory_processes` — pslist plus psscan-only processes (`source='psscan'`, flagged with a note that
    they may be hidden *or terminated*). `windows.cmdline` enriches `cmdline`/`path` by PID; missing
    processes are inserted with `source='cmdline'`. Suspicious flags/reasons are computed from known
    tool names, shared command patterns, temp/user-writable execution paths, and psscan-only status.
  - `memory_connections` — netscan/sockstat rows normalized (proto, local/remote addr+port, state,
    created, pid, process); public IPs produce `conn` IOC occurrences.
  - `memory_malfind` — per-region protection, VPN range, commit charge, capped hexdump/disassembly
    previews and notes.
  - `memory_services` — name, display name, state, type, binary path, PID.
  - `registry_entries` — scheduled tasks, UserAssist and Bash history rows are stored as structured
    entries (`category = scheduled_task | userassist | bash_history`) for unified querying.
- **Strings fallback/enrichment** (`scan_memory_strings`): streams GNU `strings` (ASCII + UTF-16LE,
  optional byte cap, hard wall-clock watchdog) and extracts suspicious command-line hits into
  `memory_string_hits`, plus conservative IOCs (`url`, `ipv4`, domain with allowlisted TLD, `sha256`,
  `email`) referenced to the strings tool run. This yields actionable evidence even when symbols are
  unavailable or the image is not a valid Volatility target.
- **Follow-up plugins**: the LLM tool `run_volatility_plugin` can run a strictly allowlisted read-only
  plugin (e.g. `windows.privileges.Privs`, `windows.dlllist.DllList`) with optional PIDs, saving output
  to the case artifacts dir and returning up to 60 rows.

### 2.3 Disk (`disk_parser.py`)
- EWF: `convert_ewf_to_raw` uses `pyewf.glob` (discovers `.E01/.E02/…`) and streams to
  `artifacts/disk/cache/ev_<id>.raw` after a free-space check; media size and acquisition header/hash
  values are recorded. The raw cache is deleted in a `finally` block after extraction unless
  `DFIR_EWF_KEEP_CACHE=1` (subsequent analysis needs only DB rows). If `pyewf` is unavailable or fails,
  TSK is attempted directly on the original E01 (works only when the system `libewf` supports it).
- Partition/filesystem discovery: `mmls` parsed into data partitions; each partition is validated with
  `fsstat -o <start>`; when no partition table exists, `fsstat` at offset 0 covers whole-volume
  filesystems (e.g. raw ext4). Every filesystem produces a `disk_partitions` row.
- File listing: `fls -o <offset> -r -p -m /` (bodyfile format) parsed into `disk_files`: path, inode,
  mode, uid/gid, size, atime/mtime/ctime/crtime, `deleted` from the `(deleted)` suffix, directory flag,
  and a high-value category (`webshell`, `persistence`, `registry_hive`, `evtx`, `suspicious_script`,
  `executable_suspicious`, `sensitive`, `credential_material`, `archive_suspicious`, `browser`,
  `capture`, `other`). Listing is capped by `DFIR_MAX_DISK_FILES` (default 250k).
- Targeted extraction (`icat -o <offset>`): candidates are prioritized (registry hives & key EVTX
  logs → web shells/persistence/scripts → other EVTX), bounded per-file/per-category and by
  `DFIR_MAX_EXTRACT_BYTES` and file count. Extracted paths/hash/size are written back to `disk_files`.
  Extraction failures are counted; skipped-budget files remain listed with `extracted_path = NULL`.
- Post-extraction processing:
  - extracted EVTX → `import_evtx_file` into the same evidence ID (with `source_file`), unless a
    byte-identical standalone EVTX evidence already exists or the same hash already appeared in this
    image (`duplicate_evtx_of_evidence:<id>` flag, skipped tool run) — avoids doubled counts;
  - extracted registry hives → `registry_parser.parse_registry_hive` (case-insensitive path walk);
  - extracted scripts/persistence/web files → content pattern scan, shell-code regex, SSH-key/cron
    heuristics stored in `flags_json`, IOCs indexed with `disk` refs, timeline entries from mtime.

### 2.4 Registry (`registry_parser.py`)
Targeted extraction via `regipy`: Run/RunOnce/RunOnceEx/Explorer Run keys, Winlogon values, AppInit_DLLs,
Active Setup StubPaths, TypedPaths, Defender exclusions + Real-Time Protection flags, active control
set's Services (ImagePath/ServiceDll/Start/Type/ObjectName), LSA packages, Session Manager
BootExecute/PendingFileRenameOperations, USBSTOR enumeration and UserAssist execution history via
`regipy.plugins.ntuser.user_assist.UserAssistPlugin`. Values are normalized (lists become newline/plain
text; bytes become hex) and stored in `registry_entries` with category/hive/relpath/last-write metadata.

## 3. Database (`db.py`)

SQLite in WAL mode with foreign keys. Main tables: `cases`, `evidence`, `evtx_records`, `timeline`,
`memory_processes`, `memory_connections`, `memory_malfind`, `memory_services`, `memory_string_hits`,
`disk_partitions`, `disk_files`, `registry_entries`, `iocs`, `ioc_occurrences`, `findings`, `tool_runs`,
`agent_steps`. Indexes cover timestamps, event IDs, channels, process names/PIDs, remote addresses,
file paths/categories, IOC values, etc.

**Evidence-reference gate:** `CaseDB.validate_refs()` resolves each `"<kind>:<id>"` against a fixed
table map (`evtx`, `process`, `conn`, `malfind`, `service`, `strhit`, `disk`, `reg`, `ioc`, `tool`,
`evidence`). `insert_finding`/tool `add_finding` refuse empty or invalid refs; `update_finding` refuses
invalid refs when appending evidence. Deterministic rule findings use `upsert_rule_finding` keyed by
`(rule_id, entity_key)` so re-running detection updates open findings without clobbering analyst-set
`confirmed`/`dismissed` states.

## 4. IOC extraction (`analysis/ioc.py`)

`extract_iocs` refangs common defanged forms, masks file/registry paths before network/hash scans,
validates domains/URLs/emails against the bundled IANA TLD list, filters file-extension collisions and
private/reserved IPs (`is_public` flag), and avoids low-entropy placeholder hashes. `IOCIndex` caches
`(type, normalized) → ioc row` and records `ioc_occurrences` with unique `(ioc_id, ref_table, ref_id)`,
so repeated mentions in one record never inflate counts. `first_seen`/`last_seen` track event/artifact
times where available. Re-parsing an artifact clears its occurrences and recomputes IOC counts.

## 5. Detection engine (`analysis/detections.py`)

`run_all_detections` executes independent rule functions (EVTX, memory, disk, registry, cross-source
IOCs) and isolates failures per rule (recorded in `tool_runs`). Details and false-positive notes are in
[`DETECTIONS.md`](DETECTIONS.md). Rules write findings with real evidence refs and are fully re-runnable.

## 6. LLM client & tool loop (`llm.py`, `tools.py`, `agent.py`, `prompts.py`)

- **Client**: `urllib` POST to `<base_url>/chat/completions` with `Authorization: Bearer <key>`,
  `User-Agent: dfir-agent/1.0`. Sends `model`, `messages`, `max_tokens`, optional `temperature`,
  `tools`/`tool_choice`, and `reasoning_effort` (if rejected with 400 mentioning reasoning, retried
  without it). Retries 408/409/429/5xx/network errors with bounded backoff; error messages scrub the
  API key; usage (including provider `cost` when returned) is normalized.
- **Tools** (`tools.py`): JSON-schema declared; `ToolRegistry.execute` parses arguments, catches
  `ToolError`/exceptions into `{"error": ...}` tool messages, and caps output at 26k chars (structured
  truncation notice). Read tools cover overview, EVTX search/get, timeline, entity pivot, memory
  processes/connections/malfind, disk files, registry, IOCs, findings, safe extracted-file read,
  read-only SQL, and follow-up Volatility plugins. Write tools are only `add_finding` and
  `update_finding`.
- **Read-only SQL**: opens a separate `file:...?mode=ro` connection; requires single `SELECT`/`WITH`;
  rejects write/DDL/PRAGMA/ATTACH keywords; installs an SQLite authorizer allowing only SELECT/READ/
  FUNCTION(/RECURSIVE); 5 s progress-handler timeout; returns ≤200 rows.
- **Loop** (`agent._run_loop`): calls `chat` with tools; appends the assistant message including
  `tool_calls` and `reasoning_content` (needed by DeepSeek thinking/tool mode); executes each returned
  tool call, records `agent_steps` (LLM call + each tool call with latency/tokens/cost/preview), appends
  `role=tool` messages, and repeats until a final assistant message without tool calls. On exhausting
  `max_steps`, makes one final call with `tools=None` requesting the report from already-gathered
  evidence. Invalid tool JSON is returned as an error so the model can recover.
- **Audit**: transcript JSON written under `logs/agent_transcript.json`; token/cost totals stored in the
  run result and manifest. `dfir-agent ask` uses the same loop with a Q&A system prompt and its own
  transcript file, leaving the main report untouched.
- **Report assembly** (`report.py`): narrative validated for required headings; missing sections are
  generated deterministically and appended. Every report ends with deterministic appendices:
  - **A — Validated Findings Register:** all open/confirmed findings with severity/confidence/status,
    ATT&CK, description, recommendation, refs, and resolved evidence snippets (plus dismissed audit trail);
  - **B — Indicators of Compromise:** public, non-common indicators with counts/first/last seen/sources;
  - **C — Evidence, Coverage & Parser Diagnostics:** evidence table + non-OK tool runs;
  - **D — Methodology & Limitations:** status/parse warnings, configured limits, AI usage/caveats,
    tool methodology.
  A deterministic-only report (no LLM) fills the body with executive summary, evidence table, selected
  timeline, detailed findings, MITRE table, recommendations and gaps, followed by the same appendices.

## 7. Security model

1. **Authorization & evidence integrity:** originals are opened read-only; derived files go under the
   case dir; EWF decompression cache is deleted; SHA-256 recorded for evidence and outputs.
2. **Untrusted evidence / prompt injection:** system prompts explicitly forbid executing instructions
   found in evidence; the LLM has no shell, no network fetch, no arbitrary file write/edit tool. Tool
   args are validated; only safe read/query or finding updates are allowed.
3. **No invented evidence:** gate checks refs against live DB rows; `add_finding` requires ≥1 valid ref,
   minimum title/description length, valid severity/confidence and MITRE technique format.
4. **Read-only SQL and safe file reads:** authorizer + keyword checks + ro connection + timeout; file
   reads restricted to files under `case_dir/artifacts`, with binary detection and size caps.
5. **Secret hygiene:** API key resolved at runtime; never written to manifests, reports, transcripts, logs
   or error messages (`llm.py` scrubs occurrences). Config `redacted()` omits the key.
6. **Resource safety:** timeouts and output caps on external tools, extraction budgets, EWF free-space
   check, SQL row/time caps, LLM tool output cap, bounded agent steps.
7. **Residual risk:** a sufficiently convincing prompt injection inside evidence could still influence
   the LLM narrative or finding wording (not the deterministic appendices or underlying data). Analyst
   review is mandatory before action.

## 8. Web interface (`web_server.py`, `web/`)

`dfir-agent serve` starts a local `ThreadingHTTPServer` (Python stdlib; no Flask/FastAPI) bound to
`127.0.0.1:8765` by default. The browser SPA is served from `dfir_agent/web/` (no CDN/external assets).

- **Case discovery** (`CaseRegistry`): scans `<cases_root>/*/case.db` plus external case folders registered in
  `~/.dfir-agent/web_cases.json` (via "Open existing case folder" / `POST /api/cases/open`). Case IDs are
  restricted (`[A-Za-z0-9._-]+`, no `..`) and resolved only through this registry.
- **Jobs** (`JobManager`): one background job at a time; jobs run `pipeline.analyze_case` (new case or re-run
  existing) or `agent.ask_question` (Ask-AI). Log lines stream via polling `GET /api/jobs/<id>?since=N`; the job
  returns result/error. Jobs live in memory (last 40); restarting the server loses job logs, not case data.
- **New-case flow**: the UI browses server directories (`GET /api/browse?path=`; dirs + supported evidence files
  only, shortcuts for Home, `/mnt/c`, `/mnt/d`, `/mnt/e`, cases dir, `/`). Native `C:\...` paths are normalized to
  `/mnt/c/...`. Each evidence item carries a kind (`auto|evtx|memory|disk`); `pipeline.ingest_evidence` accepts a
  per-path `kind_overrides` map (in addition to the CLI's global `--kind`). Case directories are created under
  `cases_root/<slug>-<timestamp>`.
- **Read/query API** (all JSON, `no-store`): health (never returns the key), cases list/summary, findings with
  sanitized HTML + resolved evidence refs, timeline, EVTX list/filter/detail, memory tables
  (`processes|connections|malfind|services|strings`, `public_only` IP filter for connections), disk files +
  registry values, extracted-file preview (reuses `ToolRegistry.read_extracted_file`, artifacts-only), IOCs with
  occurrence samples, report (raw Markdown + sanitized HTML), and allowlisted exports (`report.md`,
  `findings.json`, `iocs.json`, `timeline.csv`, `case_manifest.json`, `agent_report.md`).
- **Mutations**: `POST /api/cases`, `POST /api/cases/open`, `GET /api/browse` (GET), `PATCH
  /api/cases/<id>/findings/<fid>`, `POST /api/cases/<id>/ask`, `POST /api/cases/<id>/analyze`. All bodies must be
  `application/json` (415 otherwise; cross-site HTML form posts cannot hit JSON endpoints). Finding updates go
  through `ToolRegistry.update_finding`, so the evidence-reference gate and dismissal-reason rule are identical to
  the CLI/LLM path; reopening/confirming clears stale close reasons.
- **Output safety**: report text, finding descriptions/recommendations and Ask answers are converted with
  Python-Markdown and sanitized with Bleach (`render_markdown`: tag/attribute allowlist, `http/https/mailto` link
  protocols, script/event handlers stripped). Other frontend data is inserted with HTML escaping; API errors are
  JSON. CSP-like headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`) are sent.
- **Exposure**: loopback by default; no authentication. Non-loopback `--host` requires `--allow-remote` and prints
  a warning. The API key remains server-side; `/api/health` reports only `api_key_configured` and source. If the
  server has no key, new-case LLM is disabled, Ask-AI returns HTTP 400, and the UI shows deterministic mode.
- **Frontend**: hash-routed SPA (`#/cases`, `#/new`, `#/case/<id>/<tab>`) with tabs Overview, Findings, Timeline,
  EVTX, Memory, Disk & Registry, IOCs, Report, Ask AI; job panel with live log polling; path-browser modal;
  finding triage modals; event/file/registry detail modals; re-run modal. Responsive dark theme + print styles
  for the report.

## 9. Extending

- Add an EVTX rule: write a function in `detections.py` using `db.upsert_rule_finding`, add it to
  `run_all_detections`, and document it in `DETECTIONS.md`; add unit tests with synthetic events.
- Add a content heuristic: append a `SuspiciousPattern` to `PATTERNS` in `suspicious.py`; it is picked up
  automatically by EVTX/memory/disk/registry scanning if those sources invoke `match_patterns`.
- Add an LLM tool: implement a handler on `ToolRegistry`, register it in `_handlers`, add a JSON schema
  in `_build_schemas`, and keep it read-only or gate any writes.
- Add a parser: insert normalized rows plus `tool_runs`/`timeline`/IOC occurrences, and integrate in
  `pipeline.parse_evidence_item`.
- Add a web API route/frontend tab: register the regex branch in `DFIRRequestHandler._route_api`, return JSON
  (sanitize any Markdown via `render_markdown`), add the UI in `dfir_agent/web/static/app.js` and test it in
  `tests/test_web_ui.py`; keep the server stdlib-only and mutations JSON-only.
