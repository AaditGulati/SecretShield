# Pre-deployment Public-Mode Test (local server) - actual execution

- Executed: 2026-11-30T21:38:14+05:30 (2026-11-30T16:08:14+00:00 UTC)
- Application URL: http://127.0.0.1:8502
- App located in: top-level page
- Browser: Chromium 159.0.8154.6 (Playwright), viewport 1440x1000
- UI ready after: 4.0 s
- Steps: 17 | Passed: 17 | Failed: 0
- Browser console / page errors recorded: 0

## HTTP probes

- `http://127.0.0.1:8502` -> status 200

## Steps

| # | Step | Status | Detail | Seconds |
|---|---|---|---|---|
| 1 | Open the public URL | PASSED | app found in top-level page; UI ready after 4.0s; page URL http://127.0.0.1:8502/ | 1.11 |
| 2 | Public demo mode is active | PASSED | sidebar shows 'Public demo mode' | 0.01 |
| 3 | Privacy statement distinguishes cloud processing | PASSED | privacy card describes cloud-server processing and no visitor input | 1.56 |
| 4 | No paste box or file upload exists | PASSED | 0 textareas, 0 file inputs, 0 uploader widgets, 0 main-area text boxes | 2.33 |
| 5 | Load the synthetic vulnerable sample | PASSED | preview masked; 0 of 12 known synthetic values visible | 2.43 |
| 6 | Scan and compare counts with the engine | PASSED | UI matches engine: {'Total findings': '11', 'High severity': '7', 'Medium severity': '4', 'Low severity': '0'}, risk 100/100 | 2.3 |
| 7 | Findings table is masked | PASSED | 11 findings rendered, values masked | 2.3 |
| 8 | Read-only workspace and suggested replacements | PASSED | no textarea; replacements applied in read-only masked view | 3.07 |
| 9 | Verification rescan after automatic replacements | PASSED | before/after/resolved = 11/3/8 (engine 11/3/8) | 2.27 |
| 10 | Verification rescan of the secure reference | PASSED | 0 findings after loading the secure reference | 3.0 |
| 11 | Download and validate the sanitized reports | PASSED | downloaded secretshield_report_vulnerable_sample_py.json and secretshield_report_vulnerable_sample_py.html; 11 findings; verification after=0; 0 raw values | 2.92 |
| 12 | Secure sample | PASSED | secure_sample.py: 0 findings (engine 0) | 2.13 |
| 13 | Mixed sample | PASSED | mixed_sample.py: 6 findings (engine 6) | 3.69 |
| 14 | False-positive sample | PASSED | false_positive_sample.py: 1 findings (engine 1) | 2.15 |
| 15 | About page processing location | PASSED | About page states Public demo mode and both processing locations | 2.31 |
| 16 | Clear session | PASSED |  | 1.43 |
| 17 | Application remains functional; no leaks or errors | PASSED | all pages reachable; 0 exceptions; 0 raw values across 9 page captures; 0 console errors in total (0 from the hosting wrapper) | 3.57 |

## Screenshots

| ID | File | Caption |
|---|---|---|
| DEP_01 | `evidence/deployment/local_precheck/screenshots/DEP_01_public_overview.png` | Public URL opened in Chromium: overview page with the Public demo mode sidebar notice. |
| DEP_02 | `evidence/deployment/local_precheck/screenshots/DEP_02_cloud_privacy_notice.png` | Privacy statement shown in public demo mode (cloud-server processing, no visitor input). |
| DEP_03 | `evidence/deployment/local_precheck/screenshots/DEP_03_scan_page_no_code_inputs.png` | Scanner in public demo mode: no paste box, no filename field and no file upload. |
| DEP_04 | `evidence/deployment/local_precheck/screenshots/DEP_04_sample_masked_preview.png` | Synthetic vulnerable sample selected; read-only preview with detected values masked. |
| DEP_05 | `evidence/deployment/local_precheck/screenshots/DEP_05_scan_result.png` | Scan result for vulnerable_sample.py produced by the server. |
| DEP_06 | `evidence/deployment/local_precheck/screenshots/DEP_06_findings_table.png` | Findings table with masked values only. |
| DEP_07 | `evidence/deployment/local_precheck/screenshots/DEP_07_readonly_workspace.png` | Read-only corrected-code view after applying the suggested replacements. |
| DEP_08 | `evidence/deployment/local_precheck/screenshots/DEP_08_verification_partial.png` | Verification rescan after automatic replacements: resolved and remaining findings. |
| DEP_09 | `evidence/deployment/local_precheck/screenshots/DEP_09_verification_secure_reference.png` | Verification rescan of the secure reference version: zero findings. |
| DEP_10 | `evidence/deployment/local_precheck/screenshots/DEP_10_security_report.png` | Sanitized security report showing Public demo mode and processing location. |
| DEP_11 | `evidence/deployment/local_precheck/screenshots/DEP_11_mixed_sample_result.png` | Scan result for mixed_sample.py in public demo mode. |
| DEP_12 | `evidence/deployment/local_precheck/screenshots/DEP_12_about_processing_location.png` | About page: security controls and local vs hosted processing statements. |
