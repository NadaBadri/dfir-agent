# Disclaimer & Legal Notice

`dfir-agent` is a defensive digital forensics and incident response tool intended for use by
authorized analysts, incident responders, system administrators, law-enforcement personnel and
security researchers.

- **Authorization required.** Only analyze evidence (disk images, memory captures, event logs, registry
  hives, extracted files) that you own or are legally authorized to examine. Unauthorized access to,
  or analysis of, computer systems and data may violate law and organizational policy.
- **No warranty.** The software is provided "as is", without warranty of any kind, express or implied.
  Automated detections, IOC extraction, ATT&CK mappings and LLM-generated narratives can contain errors,
  false positives or false negatives. They are investigative leads, not conclusions of fact or legal
  proof.
- **Human review required.** Every finding, confidence rating, narrative statement and recommendation
  must be reviewed and validated by a qualified analyst before containment, eradication, disclosure,
  legal action or external communication. The deterministic appendices and cited evidence rows are the
  authoritative record.
- **AI processing & privacy.** When the LLM analyst is enabled, parsed evidence excerpts (event fields,
  command lines, extracted file text, IOC contexts) are transmitted to the configured model provider
  (by default OpenCode's inference gateway for DeepSeek V4.1 Flash). Do not use a third-party endpoint
  for evidence subject to legal hold, privacy regulation, export control or confidentiality obligations
  that prohibit such transfer. Use `--no-llm` for a fully local deterministic pass.
- **Evidence integrity.** Preserve original evidence according to your organization's procedures
  (write blockers, hashing, chain-of-custody forms). This tool records SHA-256 hashes and reads
  originals read-only, but it is not a write blocker and does not replace validated forensic imaging
  procedures or accredited tool validation for courtroom use.
- **Third-party tools.** `python-evtx`, `Volatility 3`, `The Sleuth Kit`, `libewf`/`libewf-python`,
  `regipy`, and GNU `strings` are independent projects with their own licenses and limitations. Their
  output should be verified when used for high-stakes or legal purposes.
- **No liability.** The authors and contributors are not liable for any damages, loss, legal
  consequences or operational impact arising from use or misuse of this software.

By using `dfir-agent`, you accept responsibility for ensuring that your use is lawful, authorized and
consistent with applicable privacy and evidence-handling requirements.
