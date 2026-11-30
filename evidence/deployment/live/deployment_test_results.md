# Live Deployment Test - actual execution

- Executed: 2026-11-30T22:18:36+05:30 (2026-11-30T16:48:36+00:00 UTC)
- Application URL: https://aaditgulati-secretshield-app-pvehcy.streamlit.app/
- App located in: iframe https://aaditgulati-secretshield-app-pvehcy.streamlit.app/~/+/
- Browser: Chromium 159.0.8154.6 (Playwright), viewport 1440x1000
- UI ready after: 21.3 s
- Steps: 17 | Passed: 17 | Failed: 0
- Browser console / page errors recorded: 5

## HTTP probes

- `https://aaditgulati-secretshield-app-pvehcy.streamlit.app/` -> status 303 (The HTTP server returned a redirect error that would lead to an infinite loop.
The last 30x error message was:
See Other)
- `https://aaditgulati-secretshield-app-pvehcy.streamlit.app/~/+/_stcore/health` -> status 200

## Steps

| # | Step | Status | Detail | Seconds |
|---|---|---|---|---|
| 1 | Open the public URL | PASSED | app found in iframe https://aaditgulati-secretshield-app-pvehcy.streamlit.app/~/+/; UI ready after 21.3s; page URL https://aaditgulati-secretshield-app-pvehcy.streamlit.app/ | 0.97 |
| 2 | Public demo mode is active | PASSED | sidebar shows 'Public demo mode' | 0.0 |
| 3 | Privacy statement distinguishes cloud processing | PASSED | privacy card describes cloud-server processing and no visitor input | 1.5 |
| 4 | No paste box or file upload exists | PASSED | 0 textareas, 0 file inputs, 0 uploader widgets, 0 main-area text boxes | 1.69 |
| 5 | Load the synthetic vulnerable sample | PASSED | preview masked; 0 of 12 known synthetic values visible | 4.64 |
| 6 | Scan and compare counts with the engine | PASSED | UI matches engine: {'Total findings': '11', 'High severity': '7', 'Medium severity': '4', 'Low severity': '0'}, risk 100/100 | 2.51 |
| 7 | Findings table is masked | PASSED | 11 findings rendered, values masked | 2.31 |
| 8 | Read-only workspace and suggested replacements | PASSED | no textarea; replacements applied in read-only masked view | 3.55 |
| 9 | Verification rescan after automatic replacements | PASSED | before/after/resolved = 11/3/8 (engine 11/3/8) | 2.53 |
| 10 | Verification rescan of the secure reference | PASSED | 0 findings after loading the secure reference | 3.15 |
| 11 | Download and validate the sanitized reports | PASSED | downloaded secretshield_report_vulnerable_sample_py.json and secretshield_report_vulnerable_sample_py.html; 11 findings; verification after=0; 0 raw values | 3.39 |
| 12 | Secure sample | PASSED | secure_sample.py: 0 findings (engine 0) | 2.21 |
| 13 | Mixed sample | PASSED | mixed_sample.py: 6 findings (engine 6) | 3.56 |
| 14 | False-positive sample | PASSED | false_positive_sample.py: 1 findings (engine 1) | 2.16 |
| 15 | About page processing location | PASSED | About page states Public demo mode and both processing locations | 2.23 |
| 16 | Clear session | PASSED |  | 1.38 |
| 17 | Application remains functional; no leaks or errors | PASSED | all pages reachable; 0 exceptions; 0 raw values across 9 page captures; 5 console errors in total (5 from the hosting wrapper) | 3.92 |

## Screenshots

| ID | File | Caption |
|---|---|---|
| DEP_01 | `evidence/deployment/live/screenshots/DEP_01_public_overview.png` | Public URL opened in Chromium: overview page with the Public demo mode sidebar notice. |
| DEP_02 | `evidence/deployment/live/screenshots/DEP_02_cloud_privacy_notice.png` | Privacy statement shown in public demo mode (cloud-server processing, no visitor input). |
| DEP_03 | `evidence/deployment/live/screenshots/DEP_03_scan_page_no_code_inputs.png` | Scanner in public demo mode: no paste box, no filename field and no file upload. |
| DEP_04 | `evidence/deployment/live/screenshots/DEP_04_sample_masked_preview.png` | Synthetic vulnerable sample selected; read-only preview with detected values masked. |
| DEP_05 | `evidence/deployment/live/screenshots/DEP_05_scan_result.png` | Scan result for vulnerable_sample.py produced by the server. |
| DEP_06 | `evidence/deployment/live/screenshots/DEP_06_findings_table.png` | Findings table with masked values only. |
| DEP_07 | `evidence/deployment/live/screenshots/DEP_07_readonly_workspace.png` | Read-only corrected-code view after applying the suggested replacements. |
| DEP_08 | `evidence/deployment/live/screenshots/DEP_08_verification_partial.png` | Verification rescan after automatic replacements: resolved and remaining findings. |
| DEP_09 | `evidence/deployment/live/screenshots/DEP_09_verification_secure_reference.png` | Verification rescan of the secure reference version: zero findings. |
| DEP_10 | `evidence/deployment/live/screenshots/DEP_10_security_report.png` | Sanitized security report showing Public demo mode and processing location. |
| DEP_11 | `evidence/deployment/live/screenshots/DEP_11_mixed_sample_result.png` | Scan result for mixed_sample.py in public demo mode. |
| DEP_12 | `evidence/deployment/live/screenshots/DEP_12_about_processing_location.png` | About page: security controls and local vs hosted processing statements. |

## Console errors (verbatim)

- console at `https://cdn.heapanalytics.com/js/heap-.js`: `Failed to load resource: the server responded with a status of 404 ()`
- console at `https://aaditgulati-secretshield-app-pvehcy.streamlit.app/api/v1/app/event/open`: `Failed to load resource: the server responded with a status of 403 ()`
- console at `https://aaditgulati-secretshield-app-pvehcy.streamlit.app/api/v2/user/details`: `Failed to load resource: the server responded with a status of 404 ()`
- console at `https://aaditgulati-secretshield-app-pvehcy.streamlit.app/api/v2/user/details`: `Failed to load resource: the server responded with a status of 404 ()`
- console at `https://aaditgulati-secretshield-app-pvehcy.streamlit.app/api/v2/user/details`: `Failed to load resource: the server responded with a status of 404 ()`
