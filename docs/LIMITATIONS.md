# Limitations and Future Work

## Limitations

| Area | Limitation |
|---|---|
| File formats | Only `.py .js .json .env .txt .yaml .yml`, one file at a time, at most 1 MB, UTF-8 only. |
| Detection approach | Rule-based regular expressions with context checks. There is no data-flow analysis and no understanding of program semantics. |
| False positives | Benign lines that match a rule can be reported. A marker-only private-key check is reported, as LOW severity; it is the one measured false positive. |
| False negatives | Secrets under names that match no rule (for example `db_pw = "..."`, because `pw` matches no password pattern), values built at runtime (f-strings, concatenation), and encoded or obfuscated values are missed. |
| Multi-line analysis | Limited. Private-key bodies on the next line are recognised, but values split across lines and multi-line strings in general are not analysed. |
| Repository scanning | No folder, repository or Git history scanning. A secret removed from the current file can still be in history. |
| Runtime validation | Code is never executed, so runtime-only secrets are invisible. |
| Credential validity | SecretShield never checks whether a credential works. Findings are potential secrets, not confirmed ones. |
| Automatic remediation | Only simple single-line Python/JS assignments, getenv fallbacks and commented lines are rewritten. Private keys, dictionaries, function defaults and multi-finding lines need manual changes. A clean rescan does not prove that the program still works. |
| Risk score | A simple weighted count (25/10/3), not CVSS and not calibrated against real incidents. |
| Evaluation dataset | Small and synthetic, written alongside the rules, with provisional AI-generated labels. The metrics are not evidence of real-world accuracy. |
| Comparison | External tools were run with default settings on the same small dataset; one run each. |
| Interface | A single local user; no authentication; session state is lost when the browser tab is closed. |

## Future work (not implemented)

- Folder and repository scanning, and optional Git history scanning.
- More rules (cloud provider key formats, JWTs, generic high-entropy strings) with per-rule tests.
- Multi-line string and concatenation awareness.
- An allow-list or baseline file for accepted findings.
- A pre-commit hook mode for the CLI.
- An evaluation on a larger, independently labelled dataset.
