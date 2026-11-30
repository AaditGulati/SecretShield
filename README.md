# SecretShield

**Explainable hardcoded secret detection and remediation**, a local-first academic prototype (CSSF4017P, Track D, Unit IV, CO4).

- **Public demo (synthetic samples only):** https://aaditgulati-secretshield-app-pvehcy.streamlit.app/
- **Source repository:** https://github.com/AaditGulati/SecretShield

See [Public demo mode and deployment](#public-demo-mode-and-deployment) and `docs/DEPLOYMENT.md`.

SecretShield scans source code for hardcoded passwords, API keys, tokens, private keys and database connection strings (CWE-798). It explains each finding in plain language, helps you replace it with a secure pattern in a copy of the code, verifies the fix with a rescan and exports a sanitized report. Detected values are masked everywhere.

![SecretShield findings dashboard (real screenshot of the running app)](evidence/screenshots/SS_05_findings_dashboard.png)

*Findings dashboard after scanning the synthetic `vulnerable_sample.py` (captured automatically with Playwright; all credentials are fake).*

## Features

- **Five detection rules:** SS001 password, SS002 API key, SS003 token, SS004 private key, SS005 DB connection string. Each finding has an exact line and column.
- **Context validation:**
  - environment lookups, placeholders (`<YOUR_KEY>`, `${VAR}`, `****`), metadata names (`PASSWORD_MIN_LENGTH`) and runtime-built strings are ignored;
  - weak defaults such as `changeme` are reported with LOW confidence.
- **Separate severity and confidence,** with confidence based on length and Shannon entropy; overlapping matches are de-duplicated; heuristic risk score 0-100 (not CVSS).
- **Remediation guidance per finding:** risk, consequences, secure example per language, a line-level fix preview and rotation advice.
- **Corrected-code workspace:** automatic replacements for simple patterns, manual editing, and a verification rescan with before/after comparison (resolved, remaining, new, reduction %).
- **Sanitized reports:** JSON and HTML. HTML is escaped, has no scripts and uses a restrictive CSP.
- **CLI** with exit codes for scripting.

## Problem solved

Credentials written into code are exposed to everyone who can read the code, and they stay in version-control history. Mature scanners such as Gitleaks and detect-secrets find many of them, but they are command-line tools aimed at detection. SecretShield is aimed at learners: it explains each finding, guides the fix and verifies the result in one local interface.

## Architecture

```
Streamlit UI (app.py) ─┐                         ┌─> remediation.py (guidance, fixes, compare_scans)
                       ├─> utils.py (validation) ─> scanner.py + rules.py ─> models.py (masked findings)
CLI (cli.py) ──────────┘                         └─> reporting.py (sanitized JSON / HTML)
```

See `docs/ARCHITECTURE.md` and `evidence/diagrams/architecture.svg`. The engine uses only the Python standard library. There is no database, no network access and no persistent storage.

## Technology stack

Python 3.11 (3.10 or newer is supported) · Streamlit 1.67 · pytest 8.4 · Playwright 1.65 (Chromium) · Gitleaks 8.30.1 and detect-secrets 1.5.0 (comparison only)

## Installation

```bash
python -m venv .venv
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# Linux / macOS
source .venv/bin/activate

python -m pip install -r requirements.txt          # app + CLI
python -m pip install -r requirements-dev.txt      # tests, browser automation, detect-secrets
python -m playwright install chromium              # browser tests and screenshots only
```

Gitleaks is optional. `scripts/compare_tools.py` looks for `tools/gitleaks/gitleaks(.exe)` or `gitleaks` on `PATH`; download it from the official releases at https://github.com/gitleaks/gitleaks. If it is missing, the comparison records it as not executed.

## Starting the application (local mode, full features)

```bash
python -m streamlit run app.py --server.address 127.0.0.1
```

Open http://127.0.0.1:8501 (telemetry disabled). Stop the server with `Ctrl+C`. Local mode is where you paste or upload your own code. `--server.address 127.0.0.1` keeps the server reachable from this computer only. It is a launch flag because the same `.streamlit/config.toml` is also used by Streamlit Community Cloud. As a second layer, the full paste/upload features are only offered to loopback clients; anyone connecting from another machine gets the public demo mode described below.

## Public demo mode and deployment

The hosted copy runs in **public demo mode** (`deployment.py`):

| | Local mode | Public demo mode |
|---|---|---|
| When | Loopback client, no flag set | `SECRETSHIELD_PUBLIC_DEMO=1`, running on Streamlit Community Cloud, or any non-loopback client |
| Input | Paste, upload (1 MB), synthetic samples | **Built-in synthetic samples only** |
| Corrected-code workspace | Editable | Read-only, masked; only the suggested replacements or the secure reference can be rescanned |
| Where code is processed | In memory on your computer | In memory on a Streamlit Community Cloud server (US); no visitor code is accepted |
| Usage statistics | Disabled | Enabled by the hosting platform (Community Cloud forces it on) |

Public demo mode is fail-safe: a visitor cannot switch it off. The scan re-reads the bundled sample file on the server and ignores any session text, and the rescan accepts only the original sample, the suggested replacements or `secure_sample.py` (see `tests/test_deployment.py`).

Deployment steps, settings and the recorded evidence are in `docs/DEPLOYMENT.md` and `evidence/deployment/` (including the live 17/17 Playwright verification and `DEP_*` screenshots).

## CLI usage

```bash
python cli.py scan samples/vulnerable_sample.py
python cli.py scan samples/vulnerable_config.env --json
python cli.py scan samples/mixed_sample.py --output results/mixed.json
```

Exit codes: `0` no findings, `1` findings, `2` error.

## Demo workflow

1. On **Overview**, click **Run synthetic vulnerable demo**: 11 findings (HIGH 7, MEDIUM 4), risk 100/100.
2. On **Findings**, filter by severity and expand a finding for its explanation.
3. On **Remediation & Verification**, click **Apply suggested secure replacements**, then **Run verification rescan**: 11 -> 3 findings (3 need manual fixes).
4. Click **Load secure reference version**, then **Run verification rescan**: 11 -> 0 findings.
5. On **Security Report**, download the sanitized JSON or HTML report.

## Testing

```bash
python -m pytest -v                          # 129 tests (unit, security, integration, public demo mode; Streamlit AppTest)
python -m pytest tests/test_security.py -v   # 20 security tests
python scripts/browser_test.py               # 25-step Playwright journey against the real app (local mode)
python scripts/deployment_test.py --local    # 17-step public demo mode journey + DEP_* screenshots
bash scripts/run_linux_tests.sh              # pytest on Linux with only requirements.txt + pytest
python scripts/evaluate.py                   # precision / recall / F1 and before/after metrics
python scripts/compare_tools.py              # Gitleaks + detect-secrets comparison
python scripts/run_all_checks.py             # everything above + screenshots + evidence index
```

Latest recorded results (`evidence/test_results/run_all_checks_summary.md`):

- pytest: **129 passed, 0 failed** (Windows; the Linux run is in `evidence/deployment/linux/`).
- Browser journey (local mode): **25 of 25 passed**. Public demo mode pre-check: see `evidence/deployment/local_precheck/`.
- Detection on the synthetic dataset (provisional labels): TP 26, FP 1, FN 0; precision 0.963, recall 1.000.
- Remediation on `vulnerable_sample.py`: 11 -> 3 with automatic fixes (72.7%), 11 -> 0 with the secure rewrite.

The dataset is small and synthetic, so these numbers are not evidence of real-world accuracy.

## Screenshot reproduction

```bash
python scripts/capture_screenshots.py    # starts its own local server; writes evidence/screenshots/SS_01..SS_28
python scripts/build_tech_evidence.py    # TECH_01..TECH_21 rendered technical evidence
python scripts/build_evidence_index.py   # evidence/EVIDENCE_INDEX.md, gallery.html, contact sheet
```

## Evidence directory

| Path | Contents |
|---|---|
| `evidence/EVIDENCE_INDEX.md` | Index of every evidence item with captions, timestamps, checks and report sections |
| `evidence/gallery.html`, `evidence/contact_sheet_screenshots.png` | Visual overview |
| `evidence/screenshots/` | 28 live application screenshots + manifest |
| `evidence/technical/` | 21 rendered technical evidence images (source excerpts and recorded logs) + HTML sources |
| `evidence/test_results/` | pytest output, evaluation metrics, final summary |
| `evidence/browser_tests/` | Browser journey results, including the failed first run |
| `evidence/scan_results/` | CLI outputs and sanitized scan JSON for each sample |
| `evidence/comparison/` | Comparison results and sanitized external-tool output |
| `evidence/reports/` | Sanitized reports downloaded from the running app |
| `evidence/diagrams/` | Architecture and threat-model diagrams (SVG) |
| `evidence/logs/` | Setup, installation, server and run logs |
| `evidence/deployment/` | Pre-publication review, Linux test run, public-mode pre-check and live deployment test with DEP_* screenshots |

## Security and privacy notes

- Scanned code is treated as text and never executed, imported or sent anywhere. Uploads are held in memory only.
- The input limit is 1 MB, with an extension allow-list, a binary check and strict UTF-8 decoding.
- Values are replaced with a fixed `********` mask in the UI, CLI and reports. The editable workspace shows your own code, so it is not masked.
- Run locally with `--server.address 127.0.0.1`. The public deployment is a demo restricted to the built-in synthetic samples. Those samples are deliberately vulnerable but contain only fake, non-functional values. The original project brief said not to deploy them publicly; they are published only because a public demo was explicitly requested later, and only with the restrictions above.
- Never scan real credentials on the hosted copy (it accepts no input anyway); use local mode for your own code.
- The threat model is in `docs/THREAT_MODEL.md`; the security analysis is in `docs/SECURITY_ANALYSIS.md`.

## Known limitations

SecretShield is rule-based (5 categories), handles one file at a time and does no Git history scanning or credential-validity checks. Its automatic fixes are limited, and it is evaluated on a small synthetic dataset with provisional labels. False negatives are the main residual risk: zero findings does not prove that code is secure. See `docs/LIMITATIONS.md`.

## Documentation

`docs/`:

- `PROJECT_OVERVIEW`, `ARCHITECTURE`, `METHODOLOGY`, `THREAT_MODEL`, `SECURITY_ANALYSIS`, `LIMITATIONS`
- `TEST_PLAN`, `TEST_RESULTS`, `COMPARATIVE_ANALYSIS`, `USER_GUIDE`
- `DEVELOPMENT_LOG`, `AI_USAGE_LOG`, `HUMAN_REVIEW_CHECKLIST`, `REPORT_EVIDENCE_MAP`, `PRESENTATION_OUTLINE`, `REFERENCES`

## References

CWE-798 (https://cwe.mitre.org/data/definitions/798.html), the OWASP Secrets Management Cheat Sheet, Gitleaks, detect-secrets, and the Streamlit, Playwright, pytest and Python documentation. The full list is in `docs/REFERENCES.md`.

## AI-assistance disclosure

This prototype was built with substantial AI assistance (Cursor agent mode, Claude model). This includes the code, tests, the synthetic dataset with its **provisional** ground-truth labels, evidence automation and documentation. Details are in `docs/AI_USAGE_LOG.md`. The tasks the student must complete independently are listed in `docs/HUMAN_REVIEW_CHECKLIST.md`.
