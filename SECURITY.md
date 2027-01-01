# Security Policy

## Reporting a vulnerability

If you find a security issue in `dfir-agent` (for example: an evidence-reference gate bypass, SQL
write through `query_sql`, path traversal in `read_extracted_file`, command injection via crafted
evidence/CLI arguments, API key leakage into reports/transcripts/logs, or a prompt-injection path that
causes the agent to take unsafe actions), please report it privately to the maintainers of the
deployment where you obtained this tool, or open a confidential advisory. Include a description,
reproduction steps and the affected version/commit. Do not attach real sensitive evidence.

## Security design summary

- Evidence originals are opened read-only. The tool has no write-back path to evidence files.
- `CaseDB.validate_refs` gates every finding reference against real rows in the case database.
- `query_sql` enforces single-statement `SELECT`/`WITH`, uses a read-only SQLite connection and an
  authorizer that denies non-read operations, with a 5-second query timeout and 200-row cap.
- `read_extracted_file` restricts reads to extracted files under `<case>/artifacts`, rejects absolute
  paths and path traversal, caps bytes/chars, and detects binary content.
- External commands (`vol`, `mmls`, `fsstat`, `fls`, `icat`, `strings`) are executed without a shell
  and with timeouts/output caps. Allowed extraction paths and follow-up Volatility plugins are
  constrained.
- The LLM has no shell, no network-fetch tool and no arbitrary file-write/edit tool.
- API keys are resolved at runtime (env → OpenCode credential store → user config), kept only in
  memory, scrubbed from error messages, and omitted from manifests/transcripts/reports.
- Evidence content is treated as untrusted data in system prompts; nevertheless prompt injection
  against the LLM narrative is a residual risk. Review LLM output before taking action and prefer
  `--no-llm` when evidence must not leave the host.

## Out of scope / known limitations

- The tool does not provide a write blocker; use proper forensic acquisition controls.
- The LLM analyst sends parsed evidence excerpts to the configured inference endpoint when enabled.
- Denial-of-service via extremely large/malformed evidence is mitigated by caps/timeouts but not
  eliminated; run untrusted images inside an isolated analysis VM.
