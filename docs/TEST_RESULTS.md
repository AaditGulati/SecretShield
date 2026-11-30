# Test Results (actual execution)

All results below were produced by the commands shown and are preserved in `evidence/`. The latest complete run is `python scripts/run_all_checks.py`; its summary is in `evidence/test_results/run_all_checks_summary.md`.

## Automated tests

| Suite | Command | Result | Evidence |
|---|---|---|---|
| All pytest tests | `python -m pytest -v` | **103 passed, 0 failed** | `evidence/test_results/pytest_latest.txt` |
| Security tests only | `python -m pytest tests/test_security.py -v` | **20 passed, 0 failed** | `evidence/test_results/pytest_security_latest.txt` |
| First recorded pytest run | `python -m pytest -v` (19:17) | 103 passed | `evidence/test_results/pytest_run01_initial.txt` |

pytest results per file: `test_rules.py` 43, `test_scanner.py` 16, `test_security.py` 20, `test_remediation.py` 11, `test_reporting.py` 5, `test_integration.py` 8. Several of these are parameterised.

## Browser tests (Playwright, Chromium, real app on 127.0.0.1)

| Run | Result | Evidence |
|---|---|---|
| Run 1 (19:20) | 20 of 25 passed. The 5 failures were strict-mode locator violations in the **test script** (labels matched more than one element) | `evidence/browser_tests/browser_test_results_run01_failed.md` |
| Run 2 (19:23), after the locator fix | 25 of 25 passed | `evidence/logs/browser_test_run02_output.txt` |
| Latest (run_all_checks) | **25 of 25 passed, 0 browser console errors** | `evidence/browser_tests/browser_test_results.md` |

Selected recorded details from the latest run:

- UI metrics matched the backend result (11 total, HIGH 7, MEDIUM 4, LOW 0).
- 0 of 12 known synthetic values were visible in the findings view.
- The HIGH filter showed 7 rows.
- Before/after/resolved values were 11/3/8 after automatic replacements, and 0 remaining after the secure reference.
- The downloaded JSON report was valid, with 11 findings and 0 of 12 known synthetic values in the JSON or HTML.
- The `.exe` upload was rejected.
- The 1,200,000-byte upload was rejected.

## CLI scans (`python scripts/run_demo.py`)

| Sample | Exit code | Findings | Evidence |
|---|---|---|---|
| vulnerable_sample.py | 1 | 11 (HIGH 7, MEDIUM 4) | `evidence/scan_results/cli_vulnerable_sample_py.txt` |
| secure_sample.py | 0 | 0 | `evidence/scan_results/cli_secure_sample_py.txt` |
| mixed_sample.py | 1 | 6 | `evidence/scan_results/cli_mixed_sample_py.txt` |
| false_positive_sample.py | 1 | 1 (LOW, marker-only private-key check) | `evidence/scan_results/cli_false_positive_sample_py.txt` |
| vulnerable_config.json | 1 | 5 | `evidence/scan_results/cli_vulnerable_config_json.txt` |
| vulnerable_config.env | 1 | 4 | `evidence/scan_results/cli_vulnerable_config_env.txt` |

## Detection metrics (`python scripts/evaluate.py`, provisional ground truth)

| Filter | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| All findings | 26 | 1 | 0 | 0.9630 | 1.0000 | 0.9812 |
| Confidence >= MEDIUM | 25 | 1 | 1 | 0.9615 | 0.9615 | 0.9615 |

- The false positive is line 30 of `false_positive_sample.py` (SS004 marker-only check, reported as LOW).
- With the MEDIUM filter, the LOW-confidence `changeme` password on line 25 of `mixed_sample.py` becomes a false negative.
- 48 labelled benign lines were checked, and 1 was flagged.

## Before and after remediation (`vulnerable_sample.py`)

| Scenario | Before | After | Resolved | Remaining | New | Reduction | Risk before -> after |
|---|---|---|---|---|---|---|---|
| Secure rewrite (`secure_sample.py`) | 11 | 0 | 11 | 0 | 0 | 100.0% | 100 -> 0 |
| Automatic replacements only | 11 | 3 | 8 | 3 | 0 | 72.7% | 100 -> 60 |

The three findings that still need manual changes are:

- F009, the multi-line private key (SS004);
- F010, the Bearer header in a dictionary (SS003);
- F011, the password keyword default (SS001).

## Existing-tool comparison

See `docs/COMPARATIVE_ANALYSIS.md`. Experiment A precision/recall:

- SecretShield: 0.963 / 1.000
- detect-secrets: 0.720 / 0.692
- Gitleaks: 1.000 / 0.077

Experiment B (randomised values) recall:

- SecretShield: 11/11
- detect-secrets: 8/11
- Gitleaks: 8/11

## Genuine issues and their status

| Issue | Status |
|---|---|
| Browser test locator bug (test script) | Fixed, retested 25/25 |
| Screenshot capture defects (blank band, unreadable tall element, scroll position) | Fixed, recaptured and visually reviewed |
| F1 calculation bug in `compare_tools.py` | Fixed before results were reported |
| Engine issues found during development (line count, over-masking, widget state) | Fixed; see `docs/DEVELOPMENT_LOG.md` Entry 03 |
| Known false positive (marker-only private-key check) | **Open**, documented; reported as LOW severity |
| Ground truth is AI-generated | **Open**; student validation required |
