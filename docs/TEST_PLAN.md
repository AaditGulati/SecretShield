# Test Plan

## Objectives

1. Every rule (SS001-SS005) detects its category with the correct line number, severity and confidence.
2. Placeholders, environment references, metadata names and runtime-built strings are not reported.
3. Input controls reject unsupported, oversized, binary and invalid-UTF-8 input safely.
4. No raw secret appears in findings, CLI output, JSON or HTML reports.
5. Scanned code is never executed, and input files are never modified or copied.
6. Remediation produces correct replacements for supported patterns and manual guidance otherwise.
7. The verification rescan reports correct before/after numbers.
8. The real application works end to end in a browser.
9. Detection quality is measured against labelled data and compared with existing tools.

## Test environment

| Item | Value (recorded in `evidence/logs/dependency_versions.txt`) |
|---|---|
| OS | Windows 10.0.26300 |
| Python | 3.11.7 in `.venv` |
| Test tools | pytest 8.4.2, Playwright 1.65.2 (Chromium), Streamlit 1.67.0 `AppTest` |
| Comparison tools | Gitleaks 8.30.1, detect-secrets 1.5.0 |
| App under test | `streamlit run app.py` on `127.0.0.1` (free port from 8501), headless |

## Dataset

The dataset is synthetic only, in `samples/`. Labels are in `samples/ground_truth.json` and are **provisional**.

| File | Expected secrets | Purpose |
|---|---|---|
| `vulnerable_sample.py` | 11 | All five categories, including a Bearer header and a keyword default |
| `secure_sample.py` | 0 | Corrected version using `os.getenv` / protected key file |
| `mixed_sample.py` | 6 | Secrets among env lookups, placeholders and benign strings (weak default, getenv fallback, commented token, URI in a dict) |
| `false_positive_sample.py` | 0 | Benign lines that look like secrets |
| `vulnerable_config.json` | 5 | JSON configuration |
| `vulnerable_config.env` | 4 | `.env` with unquoted values |

## Test suites

| Suite | File | What it covers |
|---|---|---|
| Rules | `tests/test_rules.py` | Each category, name rules, placeholder filtering, test/example values still reported, private-key marker, connection-string variants, entropy, regex performance |
| Scanner | `tests/test_scanner.py` | Line numbers vs. ground truth, ordering, determinism, config formats, de-duplication, env references, runtime strings, comments, weak defaults, getenv fallback, empty input, risk score, `mask_source` |
| Security | `tests/test_security.py` | Unsupported, missing and directory inputs; size limits (over and exact); binary; invalid UTF-8; malformed content; filenames; no execution; no file changes; no network; no secrets in findings, errors, reports or CLI; HTML escaping; CLI overwrite refusal; no eval/exec/shell=True/pickle in sources |
| Remediation | `tests/test_remediation.py` | Guidance completeness, Python/JS/fallback previews, manual cases, `apply_fixes`, comparisons (full, remaining/new, zero baseline, line independence, no secrets) |
| Reporting | `tests/test_reporting.py` | Structure, JSON round-trip, verification section, base filename, script-free HTML with CSP |
| Integration | `tests/test_integration.py` | CLI on samples, JSON output, unsupported file, all samples scan, Streamlit `AppTest` demo flow and empty-input validation |
| Browser | `scripts/browser_test.py` | 25-step journey in Chromium: scan, findings, masking, filter, remediation, rescan, report download and validation, secure/empty/unsupported/oversized input, clear session, methodology, console errors |
| Evaluation | `scripts/evaluate.py` | TP/FP/FN, precision, recall and F1 (all findings, and confidence >= MEDIUM); before/after |
| Comparison | `scripts/compare_tools.py` | Gitleaks and detect-secrets on the same files (experiments A and B) |

## Key expected results

| Case | Expected |
|---|---|
| `vulnerable_sample.py` | 11 findings on lines 5, 6, 8, 9, 11, 12, 14, 15, 17, 24, 28; all 5 rules |
| `secure_sample.py` | 0 findings with a "does not prove secure" note |
| Oversized input (>1,048,576 bytes) | Rejected before reading; clear message |
| `.exe` upload | Rejected: unsupported type |
| Downloaded report | Valid JSON, 11 findings, none of the 12 known synthetic values present |
| Automatic replacements on the vulnerable sample | 8 fixed automatically, 3 manual; the rescan shows the 3 remaining |
| Secure reference rescan | 11 resolved, 0 remaining, 0 new |

## How to run

```bash
python -m pytest -v
python scripts/browser_test.py
python scripts/evaluate.py
python scripts/compare_tools.py
python scripts/run_all_checks.py   # everything, with evidence
```
