# dfir-agent — Submission Notes

**Project:** `dfir-agent` v1.1.0 — AI-assisted Digital Forensics & Incident Response agent
**Scope:** Windows Event Logs (`.evtx`), memory images (`.raw`/`.mem`), disk images (`.E01`/`.dd`, plus raw `.raw` disk override).
**Model:** DeepSeek V4.1 Flash via an OpenAI-compatible endpoint (`https://opencode.ai/inference/openai/v1`), with a deterministic offline mode (`--no-llm`).

## What is in this archive

| Path | Content |
|---|---|
| `README.md` | Overview, quick start, web interface, configuration, limitations |
| `docs/ARCHITECTURE.md` | Pipeline, parsers, database, tools, evidence gate, web server design |
| `docs/DETECTIONS.md` | All deterministic detection rules, logic, ATT&CK mappings, false-positive notes |
| `docs/screenshots/` | Screenshots of the web interface |
| `dfir_agent/` | Python package (CLI, parsers, detections, agent loop, report builder, web server + UI assets) |
| `tests/` + `tests/fixtures/` | 42 pytest tests + third-party test fixtures (EVTX, ext4 DD, split E01, registry hives) |
| `examples/demo-case/` | Full output of a real DeepSeek V4.1 Flash investigation on a synthetic multi-artifact case |
| `SKILL.md`, `agents/dfir.md` | OpenCode skill + subagent integration |
| `install.sh`, `pyproject.toml`, `requirements.txt` | Installer and dependencies |
| `DISCLAIMER.md`, `SECURITY.md`, `LICENSE` | Legal/security notes, MIT license |

**Not included:** `.venv/` (machine-specific virtualenv), API keys, OpenCode credentials, or any private evidence. The demo case was built from synthetic/constructed evidence and public test fixtures only.

## Quick evaluation (no setup needed)

Open `examples/demo-case/report.md` — full report (AI narrative + deterministic Appendices A–D), or inspect:
- `examples/demo-case/findings.json` — validated findings register
- `examples/demo-case/iocs.json` — indicators with occurrence contexts
- `examples/demo-case/timeline.csv` — unified timeline (2,330 entries)
- `examples/demo-case/case_manifest.json` — evidence SHA-256, parser coverage, model usage
- `examples/demo-case/agent_report.md` — raw AI narrative

Demo summary: 2,261 distinct EVTX records, 35 disk files (8 extracted), 485 registry values, 3 memory string hits, 617 IOCs. Findings register: **28 total, 23 active** (4 critical, 7 high, 11 medium, 1 low), 5 dismissed; the analyst confirmed 10 rule findings, dismissed 5 as provisioning noise, downgraded unsupported memory-only claims, and added 3 new evidence-backed findings. Real run: 21 steps, 70 tool calls, ~1.11M tokens, ~$0.027.

## Run it

### Linux (Kali/Ubuntu) or Windows via WSL2

Requirements: Python ≥ 3.10, `python3-venv`, `unzip`, Sleuth Kit (`mmls`, `fsstat`, `fls`, `icat`), GNU `strings` (`binutils`).

```bash
# Linux
sudo apt update && sudo apt install -y python3 python3-venv python3-pip unzip sleuthkit binutils
cd dfir-agent
bash install.sh

# Windows: run the commands above inside WSL2 Ubuntu (unzip into ~/dfir-agent)
```

Provide an API key (not included): environment `DFIR_API_KEY`, or `~/.config/dfir-agent/config.json`:

```json
{"api_key": "oc_sk_...", "model": "deepseek-v4.1-flash", "base_url": "https://opencode.ai/inference/openai/v1"}
```

On the author's machine the key is detected automatically from the active OpenCode credential store. Without a key the system runs deterministic-only (`--no-llm`).

### Terminal

```bash
cd dfir-agent
.venv/bin/dfir-agent doctor --check-api
.venv/bin/dfir-agent analyze tests/fixtures/security.evtx \
  --case-dir /tmp/dfir-check --no-llm
.venv/bin/dfir-agent status /tmp/dfir-check
.venv/bin/dfir-agent serve        # web dashboard at http://localhost:8765
```

`analyze` needs no network in `--no-llm` mode. `tests/fixtures/` contains a real 2,261-record `security.evtx`; other fixtures cover ext4, split E01, and registry parsing. Run the test suite with `.venv/bin/python -m pytest -q` (42 tests).

### Web interface

Run `.venv/bin/dfir-agent serve`, open `http://localhost:8765` (WSL2 forwards localhost to Windows). Create a case, browse/select evidence (`.raw` default Memory, can switch to Disk), watch live logs, then triage findings, browse EVTX/memory/disk/registry/IOCs, view/print/download the report and use Ask AI. To open the provided demo: **Open case folder** → `examples/demo-case` (absolute path), or copy it into `~/.dfir-agent/cases/`.

The interface is black/grey, loopback-only by default, and has no authentication. AI modes send parsed evidence excerpts to the configured LLM endpoint; use `--no-llm` to keep everything local.

## Honest limitations

The `.mem` in the demo is intentionally not a valid kernel memory image (Volatility fails; strings fallback is used and reported as a gap). The synthetic disk has uniform timestamps and mixes Linux/Windows paths, which the analyst explicitly flags. Real memory parsing depends on Volatility 3 symbols (downloaded on first use unless cached/offline). Rules are triage heuristics; LLM narratives require analyst review. No external network/EDR telemetry is queried.
