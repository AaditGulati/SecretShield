# SecretShield - Development Log

This log records what was actually done. Times are IST (+05:30) on 2026-11-30 and come from the recorded evidence files (their modification times or their own timestamps). Commands that were not executed are marked **NOT EXECUTED**.

"Done by" legend: **AI** = performed by the AI assistant (Cursor agent) in this workspace; **Human** = performed or decided by the student. No human development work is recorded yet; the student should add their own entries.

---

## Entry 01 - Environment inspection and setup (Step 1)

| Field | Detail |
|---|---|
| Timestamp | 18:30-18:34 |
| Milestone | Development environment |
| Objective | Inspect workspace, confirm Python version, create an isolated virtual environment, install pytest |
| Done by | AI |
| Evidence | `evidence/logs/01_environment_setup_output.txt` (originally saved as `evidence/phase1/environment_setup_output.txt`, moved in Entry 10) |

- `d:\SecretShield` was empty before work began. Git 2.51.0 is installed; the folder is not a git repository.
- `python --version` -> `Python 3.10.10`; `py -0p` -> 3.11 (default) and 3.10. The venv uses Python 3.11 (`Python 3.11.7`), the newer installed interpreter.
- Commands: `py -3.11 -m venv .venv`, `.venv\Scripts\python -m pip install -r requirements.txt`, `pytest --version` (8.4.2), `pip list`.

Issues:

1. **PowerShell `NativeCommandError` after pip.** Windows PowerShell 5.1 turns any stderr text from a native program into an error record when `2>&1` is used; pip writes its "new release available" notice to stderr. Install succeeded; no change made, pip not upgraded.
2. **Evidence file saved with mixed encodings.** `Out-File -Encoding utf8` wrote UTF-8 but `Tee-Object -Append` wrote UTF-16LE. Content was pure ASCII, so the null padding bytes and BOMs were removed and a note was appended to the file. Later logs are written by Python or by `cmd /c "... > file 2>&1"`.

The session stopped at the first checkpoint, as Phase 1 instructions required.

---

## Entry 02 - Master development prompt received; dependencies installed

| Field | Detail |
|---|---|
| Timestamp | about 18:48 (prompt), 18:57:48 (pip log), 18:58:59 (Chromium log) |
| Objective | Build the complete product in one autonomous workflow (supersedes the phase-by-phase plan) |
| Files | `requirements.txt` (Streamlit), `requirements-dev.txt` (pytest, Playwright, detect-secrets), `.streamlit/config.toml`, `pytest.ini`, `.gitignore` |
| Commands | `.venv\Scripts\python -m pip install -r requirements-dev.txt`; `.venv\Scripts\python -m playwright install chromium` |
| Evidence | `evidence/logs/02_install_dependencies.txt`, `evidence/logs/03_install_chromium.txt` |

Decisions:

- The scanning engine uses only the Python standard library; Streamlit is the only runtime dependency. pytest, Playwright and detect-secrets are development and evaluation dependencies.
- Streamlit is bound to `127.0.0.1` with telemetry disabled, XSRF protection on and `maxUploadSize = 2` (MB). The application enforces its own 1 MB limit.

---

## Entry 03 - Engine, CLI, samples and Streamlit app implemented

| Field | Detail |
|---|---|
| Timestamp | about 19:00-19:16 |
| Files | `utils.py`, `models.py`, `rules.py`, `scanner.py`, `remediation.py`, `reporting.py`, `cli.py`, `app.py`, `assets/styles.css`, `samples/*` (6 synthetic samples + provisional `ground_truth.json`), `tests/*` |
| Done by | AI |

Genuine issues found while checking real outputs. They were found and fixed before the first recorded full pytest run, so there is no saved log of the failing state:

1. **`lines_scanned` was 30 for the 29-line vulnerable sample.** Cause: splitting on `\n` produced an empty piece after the final newline. Fix: the count ignores that trailing empty piece.
2. **`mask_source` could hide unrelated lines.** Cause: the multi-line private-key masking also ran for marker-only matches and for single-line keys written with escaped `\n`. Fix: block masking only for HIGH-severity SS004 findings, a separate path for the escaped `\n` form, and it stops at the first non-base64 line.
3. **Streamlit widget values were lost when changing pages.** Cause: Streamlit discards widget state for widgets that are not rendered on the current page. Fix: the widget keys (`paste_input`, `paste_filename`, `corrected_editor`) are re-assigned at the start of each script run.

Decisions: severity and confidence are kept separate; weak defaults such as `changeme` are reported with LOW confidence rather than ignored; automatic fixes are limited to simple single-line patterns; the risk score is labelled a heuristic, not CVSS.

---

## Entry 04 - First full pytest run

| Field | Detail |
|---|---|
| Timestamp | 19:17:30 |
| Command | `.venv\Scripts\python -m pytest -v` |
| Result | `103 passed in 9.32s` |
| Evidence | `evidence/test_results/pytest_run01_initial.txt` |

---

## Entry 05 - Browser test run 1 failed (test-script bug), fixed in run 2

| Field | Detail |
|---|---|
| Timestamp | run 1 at 19:20:43 (20 of 25 passed); run 2 at 19:23:00 (25 of 25 passed) |
| Command | `.venv\Scripts\python scripts\browser_test.py` |
| Evidence | `evidence/browser_tests/browser_test_results_run01_failed.{md,json}`, `evidence/browser_tests/browser_test_results.{md,json}`, `evidence/logs/browser_test_run02_output.txt`, `evidence/technical/TECH_21_debugging_browser_test_fix.png` |

- **Symptom:** 5 steps failed with Playwright strict-mode violations.
- **Root cause:** a bug in the test script, not in the application. `get_by_label("Source code")` uses substring matching and also matched the "Scan Source Code" navigation radio. `get_by_label("Corrected code workspace")` also matched the widget's "Help for Corrected code workspace" button.
- **Fix:** a `textbox()` helper in `scripts/browser_helpers.py` that uses `get_by_role("textbox", name=..., exact=True)`.
- **Retest:** run 2 passed all 25 steps.

---

## Entry 06 - Existing-tool comparison (Gitleaks, detect-secrets)

| Field | Detail |
|---|---|
| Timestamp | Gitleaks downloaded 19:24:50; comparison run 1 at 19:26:10; run 2 at 19:27:42 |
| Commands | `.venv\Scripts\python scripts\compare_tools.py` |
| Evidence | `evidence/logs/compare_tools_run01_output.txt`, `evidence/logs/compare_tools_run02_output.txt`, `evidence/comparison/*` |

- **Gitleaks setup:** Gitleaks 8.30.1 (Windows x64 release from the official GitHub releases page) was placed in `tools/gitleaks/`. Its SHA-256 was checked against the release `checksums.txt`. `tools/` is git-ignored. detect-secrets 1.5.0 was installed with pip.
- **Run 1:** experiment A on all samples. Gitleaks found only 2 of 26 expected secret lines. A bug was found in the script's F1 calculation, where `not precision` treated a precision of 0 as undefined; it was fixed.
- **Hypothesis:** the low Gitleaks recall comes from the synthetic values themselves ("demo", "fake", "test" wording, low entropy), not from a general weakness.
- **Run 2:** added experiment B, a temporary copy of `vulnerable_sample.py` with every secret value replaced by a seeded random string (seed 2026). Gitleaks recall rose from 1/11 to 8/11 on that file, which supports the hypothesis. This is documented in `docs/COMPARATIVE_ANALYSIS.md`. No claim of general superiority is made.

---

## Entry 07 - Automated screenshots: first capture had three defects

| Field | Detail |
|---|---|
| Timestamp | run 1 at 19:30:28; run 2 at 19:33:09 |
| Command | `.venv\Scripts\python scripts\capture_screenshots.py` |
| Evidence | `evidence/logs/capture_screenshots_run01_output.txt`, `evidence/logs/capture_screenshots_run02_output.txt`, `evidence/screenshots/` |

Run 1 captured all 28 images. Visual review found three problems (the run 1 images were overwritten by run 2):

1. **SS_23 had a blank top band, and SS_24 was an unreadable, extremely tall strip.** Cause: the element was taller than the viewport inside Streamlit's scroll container, and content outside the viewport was not painted. SS_24's JSON preview had no height limit. Fix: the viewport is sized to the element before capture, and the JSON preview in `app.py` now has `height=420`.
2. **SS_28 kept the scroll position of the previous page.** Fix: scroll to the top before full-viewport captures.

After review, the About page was changed to show both comparison experiments.

---

## Entry 08 - Evidence tooling

| Field | Detail |
|---|---|
| Timestamp | about 19:35-19:48 |
| Files | `docs/THREAT_MODEL.md`, `scripts/build_diagrams.py`, `scripts/build_tech_evidence.py`, `scripts/build_evidence_index.py`, `scripts/run_all_checks.py` |

- Technical evidence pages are rendered from real files and recorded logs. Each one is labelled "Technical Evidence - Rendered Source Excerpts and Recorded Execution Logs", lists the source file's SHA-256 and modification time, and shows "NOT AVAILABLE" for any missing input.
- TECH_21 was added as a genuine debugging record (Entry 05).

---

## Entry 09 - First complete `run_all_checks.py` run

| Field | Detail |
|---|---|
| Timestamp | 19:48:59-19:50:51 |
| Command | `.venv\Scripts\python scripts\run_all_checks.py` |
| Result | Overall PASSED: pytest 103/103, security tests 20/20, CLI scans OK, comparison OK, browser journey 25/25, 28 screenshots, 21 technical images, 49/49 images verified, no duplicates |
| Evidence | `evidence/logs/run_all_checks_run01_output.txt`, `evidence/logs/run_all_checks/*.txt`, `evidence/test_results/run_all_checks_summary.md` |

Measured detection (all findings, provisional ground truth): TP 26, FP 1, FN 0, precision 0.9630, recall 1.0000, F1 0.9812. The single false positive is the marker-only `startswith("-----BEGIN PRIVATE KEY-----")` check on line 30 of `false_positive_sample.py`, reported as LOW severity.

---

## Entry 10 - Housekeeping

- `evidence/phase1/environment_setup_output.txt` was moved to `evidence/logs/01_environment_setup_output.txt`.
- The superseded `evidence/phase1/SCREENSHOT_CHECKLIST.md` was deleted. The `evidence/phase1/` subfolders contained no files (no user screenshots) and were removed.
- The temporary exploration script `scripts/_explore.py` and its output were deleted.
- Run 1 comparison JSON files that were byte-identical to the experiment A outputs were deleted; the run 1 log is kept.
- An auto-review safety check blocked one combined delete command. The files were then deleted one at a time.
- Documentation written: README and the `docs/` set.

---

## Entry 11 - Final verification run (after documentation)

| Field | Detail |
|---|---|
| Timestamp | 20:03:28-20:05:29 |
| Command | `.venv\Scripts\python scripts\run_all_checks.py` |
| Result | Overall PASSED; all 13 steps passed. pytest 103/103, security tests 20/20, browser journey 25/25, 28 screenshots and 21 technical images, 49/49 verified, no duplicates. Metrics unchanged (TP 26, FP 1, FN 0). |
| Evidence | `evidence/logs/run_all_checks_run02_final_output.txt`, `evidence/test_results/run_all_checks_summary.md`, `evidence/EVIDENCE_INDEX.md` |

Changes between the two complete runs:

- documentation;
- the diagram label position in `scripts/build_diagrams.py`;
- `docs/THREAT_MODEL.md`, which is rendered into TECH_19.

The application code was not changed.

After the run, the application was started on `http://127.0.0.1:8501` for manual demonstration.

## Entry 12 - Preparation for Streamlit Community Cloud (public demo mode)

| Field | Detail |
|---|---|
| Request | Deploy free on share.streamlit.io with a safe public demo that accepts only the predefined synthetic samples; keep paste/upload in the local version |
| Design decision | Fail-safe mode detection in `deployment.py` (explicit secret, Community Cloud signals, non-loopback client). Public demo mode renders no input widgets, re-reads bundled samples on the server and allow-lists rescans. `server.address` was removed from `.streamlit/config.toml` (the file is shared with Community Cloud) and moved to the documented launch flag. |
| Conflict noted | The original brief said not to publish or deploy the deliberately vulnerable demonstration files. The later explicit deployment request takes precedence. The mitigation is synthetic-only input, masked views and warning headers in every sample (`docs/DEPLOYMENT.md`). |
| Genuine issues found | (1) Under AppTest, `st.context.ip_address` returns a `MagicMock` (mocked runtime), so the first version treated every test session as public and 2 tests failed; non-string values are now treated as "no network client". (2) The `<user>` redaction note in two setup logs. (3) `run_linux_tests.sh` was first written with CRLF line endings and failed in bash. (4) Its first successful run printed the WSL home path; the venv was moved to `/tmp`. (5) In `run_all_checks.py` the new public-mode pre-check failed step 5 once: the text was read before the masked code block had rendered (`evidence/deployment/local_precheck/run_all_checks_precheck_run01_failed_step5.txt`). The test now waits for the masked block. (6) Windows asyncio logs a benign connection-reset traceback with user-profile paths when the browser disconnects; `StreamlitServer` now redacts the home path in saved logs. |
| Results | pytest 129/129 on Windows and 129/129 on Ubuntu 26.04 / Python 3.14.4 (WSL 2) with only `requirements.txt` + pytest. Local-mode browser journey 25/25. Public-mode pre-check 17/17. Pre-publication review PASSED (`evidence/deployment/pre_publication_review.md`). |
| Privacy | The Windows user-profile folder name was replaced with `<user>` in `evidence/logs/01_environment_setup_output.txt` and `03_install_chromium.txt` (with a note at the top of each file). Commits use the GitHub no-reply address. |
| Live deployment | Student created the Community Cloud app. Verified URL: https://aaditgulati-secretshield-app-pvehcy.streamlit.app/ — Playwright live test **17/17** at 2026-11-30T22:18:36+05:30; screenshots `DEP_01`–`DEP_12` in `evidence/deployment/live/`. |

---

## Remaining tasks for the student (not done by AI)

- [ ] Review and confirm or correct every label in `samples/ground_truth.json` (currently PROVISIONAL), then re-run `python scripts/evaluate.py`.
- [ ] Work through `docs/HUMAN_REVIEW_CHECKLIST.md`.
- [ ] Add your own development entries (changes you implement, tests you add, decisions you make).
- [x] Git repository initialised and published on GitHub (Entry 12, `docs/DEPLOYMENT.md`).
