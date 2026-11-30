# SecretShield Evidence Index

Generated: 2026-11-30T22:20:02+05:30 by `python scripts/build_evidence_index.py`

All application screenshots were captured automatically with Playwright (Chromium) from the real application running on 127.0.0.1 in local mode. Deployment screenshots were captured the same way from a local server in public demo mode (pre-check) and from the public Streamlit Community Cloud URL (live). Technical evidence images are rendered HTML pages built from real source files and recorded command outputs; they are labelled "Technical Evidence — Rendered Source Excerpts and Recorded Execution Logs" and are not IDE or terminal screenshots.

## Summary

- Application screenshots: 28 (expected 28)
- Technical evidence images: 21 (TECH_01-TECH_20 required; TECH_21 is an additional genuine debugging record)
- Deployment pre-check screenshots: 12
- Live deployment screenshots: 12
- Images verified (exists, non-empty, valid PNG, dimensions, SHA-256 matches manifest): 73 of 73
- Byte-identical duplicates: DEP_12, DEP_12
- Near-duplicate detection: not automated; each screenshot was produced from a distinct application state by the capture script.
- Problems: none
- Gallery: `evidence/gallery.html`; contact sheet: `evidence/contact_sheet_screenshots.png`

## Application screenshots

| Evidence ID | File | Captured | Caption | Feature | Command | Report section | Evidence type | Status | Limitations |
|---|---|---|---|---|---|---|---|---|---|
| SS_01 | `evidence/screenshots/SS_01_homepage.png` | 2026-11-30T21:13:21+05:30 | SecretShield overview page: branding, Detect-Explain-Fix-Verify-Report workflow and the five supported rules. | Overview | `python scripts/capture_screenshots.py` | 5. Implementation | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1080, 246,845 bytes) | - |
| SS_02 | `evidence/screenshots/SS_02_source_code_input.png` | 2026-11-30T21:13:22+05:30 | Source-code scanner with paste box, file upload, format/size limits and synthetic demo loaders. | Input | `python scripts/capture_screenshots.py` | 5. Implementation | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1000, 103,270 bytes) | - |
| SS_03 | `evidence/screenshots/SS_03_vulnerable_sample_loaded.png` | 2026-11-30T21:13:24+05:30 | Synthetic vulnerable sample (fake credentials only) loaded into the scanner. | Input | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1000, 160,146 bytes) | Shows the synthetic vulnerable source in the editor (fake values only). |
| SS_04 | `evidence/screenshots/SS_04_vulnerable_scan_results.png` | 2026-11-30T21:13:26+05:30 | Actual scan result for vulnerable_sample.py: finding counts by severity and heuristic risk score. | Detection | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1450, 182,609 bytes) | - |
| SS_05 | `evidence/screenshots/SS_05_findings_dashboard.png` | 2026-11-30T21:13:28+05:30 | Findings dashboard: metrics, severity distribution, risk indicator and findings table. | Findings dashboard | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1500, 203,775 bytes) | - |
| SS_06 | `evidence/screenshots/SS_06_password_detection.png` | 2026-11-30T21:13:30+05:30 | Expanded SS001 hardcoded-password finding with masked value, risk explanation and fix. | SS001 | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x659, 59,530 bytes) | - |
| SS_07 | `evidence/screenshots/SS_07_api_key_detection.png` | 2026-11-30T21:13:32+05:30 | Expanded SS002 hardcoded API key finding. | SS002 | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x633, 56,309 bytes) | - |
| SS_08 | `evidence/screenshots/SS_08_token_detection.png` | 2026-11-30T21:13:35+05:30 | Expanded SS003 authentication token finding (MEDIUM default severity). | SS003 | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x633, 57,536 bytes) | - |
| SS_09 | `evidence/screenshots/SS_09_private_key_detection.png` | 2026-11-30T21:13:38+05:30 | Expanded SS004 private-key finding; key material is redacted. | SS004 | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x678, 67,055 bytes) | - |
| SS_10 | `evidence/screenshots/SS_10_database_url_detection.png` | 2026-11-30T21:13:41+05:30 | Expanded SS005 database connection-string finding; user, password and host are masked. | SS005 | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x633, 61,388 bytes) | - |
| SS_11 | `evidence/screenshots/SS_11_severity_filter.png` | 2026-11-30T21:13:43+05:30 | Findings filtered to HIGH severity only. | Filtering | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1350, 180,907 bytes) | - |
| SS_12 | `evidence/screenshots/SS_12_masked_credentials.png` | 2026-11-30T21:13:45+05:30 | Findings table showing only masked values (fixed-length ******** mask). | Masking | `python scripts/capture_screenshots.py` | 7. Security Analysis | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x685, 86,828 bytes) | - |
| SS_13 | `evidence/screenshots/SS_13_remediation_guidance.png` | 2026-11-30T21:13:47+05:30 | Remediation guidance: what, why, consequences, secure example, line-specific replacement and rotation advice. | Remediation | `python scripts/capture_screenshots.py` | 5. Implementation | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1500, 216,584 bytes) | - |
| SS_14 | `evidence/screenshots/SS_14_corrected_code_workspace.png` | 2026-11-30T21:13:49+05:30 | Corrected-code workspace after applying automatic replacements; original shown masked on the left. | Remediation | `python scripts/capture_screenshots.py` | 5. Implementation | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x911, 165,081 bytes) | The editable workspace intentionally shows the user's own (synthetic) code unmasked; the left panel is masked. |
| SS_15 | `evidence/screenshots/SS_15_verification_results.png` | 2026-11-30T21:13:51+05:30 | Verification rescan after automatic replacements only: resolved and remaining findings. | Verification | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x310, 28,017 bytes) | - |
| SS_16 | `evidence/screenshots/SS_16_before_after_comparison.png` | 2026-11-30T21:13:54+05:30 | Before-and-after comparison after loading the secure reference version (secure_sample.py). | Verification | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x866, 107,723 bytes) | - |
| SS_23 | `evidence/screenshots/SS_23_security_report.png` | 2026-11-30T21:13:56+05:30 | Sanitized security report view including verification results, controls and limitations. | Reporting | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x1658, 217,676 bytes) | - |
| SS_24 | `evidence/screenshots/SS_24_report_download.png` | 2026-11-30T21:13:59+05:30 | Report download area with sanitized JSON preview after a successful download. | Reporting | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x605, 52,565 bytes) | - |
| SS_17 | `evidence/screenshots/SS_17_secure_code_scan.png` | 2026-11-30T21:14:02+05:30 | Actual scan of secure_sample.py: zero findings for the supported rules, with the not-a-proof caveat. | Detection | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1400, 176,071 bytes) | - |
| SS_18 | `evidence/screenshots/SS_18_mixed_sample_scan.png` | 2026-11-30T21:14:06+05:30 | Actual findings for mixed_sample.py (real fake credentials among secure references and placeholders). | Detection | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1400, 178,480 bytes) | - |
| SS_19 | `evidence/screenshots/SS_19_false_positive_test.png` | 2026-11-30T21:14:09+05:30 | Actual result for false_positive_sample.py: one LOW-severity marker-only finding (a genuine false positive). | False-positive filtering | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1250, 122,158 bytes) | - |
| SS_20 | `evidence/screenshots/SS_20_empty_input_validation.png` | 2026-11-30T21:14:13+05:30 | Validation message for an empty scan request. | Input validation | `python scripts/capture_screenshots.py` | 7. Security Analysis | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1000, 132,023 bytes) | The previous scan result remains visible below the validation message (actual application behaviour). |
| SS_21 | `evidence/screenshots/SS_21_unsupported_file_validation.png` | 2026-11-30T21:14:15+05:30 | Server-side rejection of an unsupported file type (.exe). | Input validation | `python scripts/capture_screenshots.py` | 7. Security Analysis | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1000, 132,388 bytes) | The previous scan result remains visible below the validation message (actual application behaviour). |
| SS_22 | `evidence/screenshots/SS_22_oversized_input_validation.png` | 2026-11-30T21:14:18+05:30 | Rejection of a 1,200,000-byte upload that exceeds the 1 MB limit. | Input validation | `python scripts/capture_screenshots.py` | 7. Security Analysis | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1000, 135,016 bytes) | The previous scan result remains visible below the validation message (actual application behaviour). |
| SS_25 | `evidence/screenshots/SS_25_detection_methodology.png` | 2026-11-30T21:14:20+05:30 | Detection rules and methodology explained in the application. | Methodology | `python scripts/capture_screenshots.py` | 4. Design and Methodology | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x977, 170,718 bytes) | - |
| SS_26 | `evidence/screenshots/SS_26_security_controls.png` | 2026-11-30T21:14:21+05:30 | Security controls built into SecretShield and ethical boundaries. | Security controls | `python scripts/capture_screenshots.py` | 7. Security Analysis | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x861, 148,585 bytes) | - |
| SS_27 | `evidence/screenshots/SS_27_product_comparison.png` | 2026-11-30T21:14:23+05:30 | Existing-tool comparison: measured results on the synthetic dataset and documented feature differences. | Comparison | `python scripts/capture_screenshots.py` | 3. Background | Live application browser screenshot (Playwright, Chromium) | Captured and verified (980x878, 129,712 bytes) | Comparison numbers come from a small synthetic dataset and are biased in SecretShield's favour. |
| SS_28 | `evidence/screenshots/SS_28_final_application_overview.png` | 2026-11-30T21:14:28+05:30 | Final overview after a full Detect-Explain-Fix-Verify run (session summary populated). | Overview | `python scripts/capture_screenshots.py` | 6. Testing and Results | Live application browser screenshot (Playwright, Chromium) | Captured and verified (1440x1080, 259,308 bytes) | - |

## Technical evidences

| Evidence ID | File | Captured | Caption | Feature | Command | Report section | Evidence type | Status | Limitations |
|---|---|---|---|---|---|---|---|---|---|
| TECH_01 | `evidence/technical/TECH_01_environment_setup.png` | 2026-11-30T21:15:15+05:30 | Environment setup: Recorded output of the initial environment setup and the dependency versions captured by run_all_checks.py. | Environment setup | `python scripts/build_tech_evidence.py` | 5. Implementation | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x3058, 266,086 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_02 | `evidence/technical/TECH_02_project_structure.png` | 2026-11-30T21:15:16+05:30 | Project structure: Files that make up the SecretShield prototype. | Project structure | `python scripts/build_tech_evidence.py` | 5. Implementation | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x2960, 169,561 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_03 | `evidence/technical/TECH_03_detection_rules.png` | 2026-11-30T21:15:16+05:30 | Detection rules (rules.py): Rule metadata and the bounded regular expressions used for the five CWE-798 categories. | Detection rules (rules.py) | `python scripts/build_tech_evidence.py` | 4. Design and Methodology | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x2413, 224,505 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_04 | `evidence/technical/TECH_04_scanner_implementation.png` | 2026-11-30T21:15:16+05:30 | Scanner implementation (scanner.py): Public scan_text() entry point: validation, per-line rule matching, de-duplication and Finding creation. | Scanner implementation (scanner.py) | `python scripts/build_tech_evidence.py` | 5. Implementation | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x1966, 167,433 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_05 | `evidence/technical/TECH_05_context_validation.png` | 2026-11-30T21:15:16+05:30 | Context validation and false-positive filtering: Placeholder / environment-reference filters, confidence scoring and overlap de-duplication. | Context validation and false-positive filtering | `python scripts/build_tech_evidence.py` | 4. Design and Methodology | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x2491, 224,316 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_06 | `evidence/technical/TECH_06_secret_masking.png` | 2026-11-30T21:15:16+05:30 | Secret masking: Fixed-length masking, export fields that exclude the raw span, masking of code views, and the test that checks it. | Secret masking | `python scripts/build_tech_evidence.py` | 7. Security Analysis | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x2510, 207,568 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_07 | `evidence/technical/TECH_07_input_security_controls.png` | 2026-11-30T21:15:16+05:30 | Input security controls: Size limit before reading, binary detection, strict UTF-8 decoding, server configuration and the public demo mode gate. | Input security controls | `python scripts/build_tech_evidence.py` | 7. Security Analysis | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x3601, 308,422 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_08 | `evidence/technical/TECH_08_remediation_engine.png` | 2026-11-30T21:15:16+05:30 | Remediation engine (remediation.py): Line-level secure replacement preview and application of fixes to an in-memory copy. | Remediation engine (remediation.py) | `python scripts/build_tech_evidence.py` | 5. Implementation | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x1985, 191,634 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_09 | `evidence/technical/TECH_09_verification_engine.png` | 2026-11-30T21:15:17+05:30 | Verification engine: Before/after comparison of the original and rescanned code, and the measured result on the vulnerable sample. | Verification engine | `python scripts/build_tech_evidence.py` | 6. Testing and Results | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x1609, 147,720 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_10 | `evidence/technical/TECH_10_synthetic_dataset.png` | 2026-11-30T21:15:17+05:30 | Synthetic dataset: Synthetic samples and provisional ground-truth labels. All credentials are fake. | Synthetic dataset | `python scripts/build_tech_evidence.py` | 6. Testing and Results | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x1308, 109,360 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_11 | `evidence/technical/TECH_11_cli_vulnerable_scan.png` | 2026-11-30T21:15:17+05:30 | CLI scan of the vulnerable sample: Recorded output of `python cli.py scan samples/vulnerable_sample.py` (values masked). | CLI scan of the vulnerable sample | `python scripts/build_tech_evidence.py` | 6. Testing and Results | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x2454, 224,845 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_12 | `evidence/technical/TECH_12_cli_secure_scan.png` | 2026-11-30T21:15:17+05:30 | CLI scan of the secure sample: Recorded output of `python cli.py scan samples/secure_sample.py`. | CLI scan of the secure sample | `python scripts/build_tech_evidence.py` | 6. Testing and Results | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x1537, 112,675 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_13 | `evidence/technical/TECH_13_pytest_results.png` | 2026-11-30T21:15:17+05:30 | pytest results: Recorded output of `python -m pytest -v` (latest run by run_all_checks.py). | pytest results | `python scripts/build_tech_evidence.py` | 6. Testing and Results | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x3136, 415,280 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_14 | `evidence/technical/TECH_14_security_test_results.png` | 2026-11-30T21:15:17+05:30 | Security test results: Recorded output of `python -m pytest tests/test_security.py -v`. | Security test results | `python scripts/build_tech_evidence.py` | 7. Security Analysis | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x991, 98,942 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_15 | `evidence/technical/TECH_15_browser_test_results.png` | 2026-11-30T21:15:17+05:30 | Browser test results (Playwright): 25-step end-to-end journey against the real application on 127.0.0.1. | Browser test results (Playwright) | `python scripts/build_tech_evidence.py` | 6. Testing and Results | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x1414, 122,984 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_16 | `evidence/technical/TECH_16_evaluation_metrics.png` | 2026-11-30T21:15:18+05:30 | Evaluation metrics: Precision, recall and before/after results calculated by scripts/evaluate.py from actual scans. | Evaluation metrics | `python scripts/build_tech_evidence.py` | 6. Testing and Results | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x1719, 122,137 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_17 | `evidence/technical/TECH_17_existing_tool_comparison.png` | 2026-11-30T21:15:18+05:30 | Existing-tool comparison: Gitleaks and detect-secrets executed on the same synthetic files (scripts/compare_tools.py). | Existing-tool comparison | `python scripts/build_tech_evidence.py` | 3. Background | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x2870, 182,172 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_18 | `evidence/technical/TECH_18_architecture_diagram.png` | 2026-11-30T21:15:18+05:30 | Architecture: Component diagram generated by scripts/build_diagrams.py and the module responsibilities. | Architecture | `python scripts/build_tech_evidence.py` | 4. Design and Methodology | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x1376, 157,297 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_19 | `evidence/technical/TECH_19_threat_model.png` | 2026-11-30T21:15:18+05:30 | Threat model: Data flow, trust boundaries and the STRIDE-based risk table from docs/THREAT_MODEL.md. | Threat model | `python scripts/build_tech_evidence.py` | 7. Security Analysis | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1309x3085, 364,723 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_20 | `evidence/technical/TECH_20_sanitized_json_report.png` | 2026-11-30T21:15:19+05:30 | Sanitized JSON report: Report downloaded from the running application by the screenshot automation; values are masked. | Sanitized JSON report | `python scripts/build_tech_evidence.py` | 6. Testing and Results | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x3154, 235,282 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |
| TECH_21 | `evidence/technical/TECH_21_debugging_browser_test_fix.png` | 2026-11-30T21:15:19+05:30 | Debugging record: browser test locator failure: Genuine failure from the first browser test run (strict-mode locator violations in the test script) and the fix. | Debugging record | `python scripts/build_tech_evidence.py` | 5. Implementation | Rendered technical evidence (generated HTML from real files and recorded logs) | Captured and verified (1280x2494, 234,013 bytes) | Rendered from real files/logs; not an IDE or terminal screenshot. |

## Deployment pre-check screenshots

| Evidence ID | File | Captured | Caption | Feature | Command | Report section | Evidence type | Status | Limitations |
|---|---|---|---|---|---|---|---|---|---|
| DEP_01 | `evidence/deployment/local_precheck/screenshots/DEP_01_public_overview.png` | 2026-11-30T21:37:36+05:30 | Public URL opened in Chromium: overview page with the Public demo mode sidebar notice. | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (1440x1000, 248,865 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |
| DEP_02 | `evidence/deployment/local_precheck/screenshots/DEP_02_cloud_privacy_notice.png` | 2026-11-30T21:37:38+05:30 | Privacy statement shown in public demo mode (cloud-server processing, no visitor input). | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (482x289, 42,459 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |
| DEP_03 | `evidence/deployment/local_precheck/screenshots/DEP_03_scan_page_no_code_inputs.png` | 2026-11-30T21:37:40+05:30 | Scanner in public demo mode: no paste box, no filename field and no file upload. | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (1440x1000, 133,559 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |
| DEP_04 | `evidence/deployment/local_precheck/screenshots/DEP_04_sample_masked_preview.png` | 2026-11-30T21:37:42+05:30 | Synthetic vulnerable sample selected; read-only preview with detected values masked. | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (1440x1000, 184,397 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |
| DEP_05 | `evidence/deployment/local_precheck/screenshots/DEP_05_scan_result.png` | 2026-11-30T21:37:45+05:30 | Scan result for vulnerable_sample.py produced by the server. | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x236, 23,443 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |
| DEP_06 | `evidence/deployment/local_precheck/screenshots/DEP_06_findings_table.png` | 2026-11-30T21:37:47+05:30 | Findings table with masked values only. | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x685, 86,830 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |
| DEP_07 | `evidence/deployment/local_precheck/screenshots/DEP_07_readonly_workspace.png` | 2026-11-30T21:37:50+05:30 | Read-only corrected-code view after applying the suggested replacements. | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x934, 149,480 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |
| DEP_08 | `evidence/deployment/local_precheck/screenshots/DEP_08_verification_partial.png` | 2026-11-30T21:37:52+05:30 | Verification rescan after automatic replacements: resolved and remaining findings. | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x311, 28,033 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |
| DEP_09 | `evidence/deployment/local_precheck/screenshots/DEP_09_verification_secure_reference.png` | 2026-11-30T21:37:55+05:30 | Verification rescan of the secure reference version: zero findings. | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x332, 31,442 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |
| DEP_10 | `evidence/deployment/local_precheck/screenshots/DEP_10_security_report.png` | 2026-11-30T21:37:58+05:30 | Sanitized security report showing Public demo mode and processing location. | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x1658, 219,295 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |
| DEP_11 | `evidence/deployment/local_precheck/screenshots/DEP_11_mixed_sample_result.png` | 2026-11-30T21:38:04+05:30 | Scan result for mixed_sample.py in public demo mode. | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x236, 23,853 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |
| DEP_12 | `evidence/deployment/local_precheck/screenshots/DEP_12_about_processing_location.png` | 2026-11-30T21:38:09+05:30 | About page: security controls and local vs hosted processing statements. | Public demo mode | `python scripts/deployment_test.py --local` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x861, 148,861 bytes) | Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy. |

## Live deployment screenshots

| Evidence ID | File | Captured | Caption | Feature | Command | Report section | Evidence type | Status | Limitations |
|---|---|---|---|---|---|---|---|---|---|
| DEP_01 | `evidence/deployment/live/screenshots/DEP_01_public_overview.png` | 2026-11-30T22:17:55+05:30 | Public URL opened in Chromium: overview page with the Public demo mode sidebar notice. | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (1440x1000, 250,272 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |
| DEP_02 | `evidence/deployment/live/screenshots/DEP_02_cloud_privacy_notice.png` | 2026-11-30T22:17:57+05:30 | Privacy statement shown in public demo mode (cloud-server processing, no visitor input). | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (482x289, 44,217 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |
| DEP_03 | `evidence/deployment/live/screenshots/DEP_03_scan_page_no_code_inputs.png` | 2026-11-30T22:17:58+05:30 | Scanner in public demo mode: no paste box, no filename field and no file upload. | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (1440x1000, 136,922 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |
| DEP_04 | `evidence/deployment/live/screenshots/DEP_04_sample_masked_preview.png` | 2026-11-30T22:18:03+05:30 | Synthetic vulnerable sample selected; read-only preview with detected values masked. | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (1440x1000, 187,717 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |
| DEP_05 | `evidence/deployment/live/screenshots/DEP_05_scan_result.png` | 2026-11-30T22:18:05+05:30 | Scan result for vulnerable_sample.py produced by the server. | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x236, 25,178 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |
| DEP_06 | `evidence/deployment/live/screenshots/DEP_06_findings_table.png` | 2026-11-30T22:18:08+05:30 | Findings table with masked values only. | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x685, 88,598 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |
| DEP_07 | `evidence/deployment/live/screenshots/DEP_07_readonly_workspace.png` | 2026-11-30T22:18:11+05:30 | Read-only corrected-code view after applying the suggested replacements. | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x934, 149,488 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |
| DEP_08 | `evidence/deployment/live/screenshots/DEP_08_verification_partial.png` | 2026-11-30T22:18:14+05:30 | Verification rescan after automatic replacements: resolved and remaining findings. | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x311, 28,047 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |
| DEP_09 | `evidence/deployment/live/screenshots/DEP_09_verification_secure_reference.png` | 2026-11-30T22:18:17+05:30 | Verification rescan of the secure reference version: zero findings. | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x332, 31,321 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |
| DEP_10 | `evidence/deployment/live/screenshots/DEP_10_security_report.png` | 2026-11-30T22:18:20+05:30 | Sanitized security report showing Public demo mode and processing location. | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x1658, 214,700 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |
| DEP_11 | `evidence/deployment/live/screenshots/DEP_11_mixed_sample_result.png` | 2026-11-30T22:18:26+05:30 | Scan result for mixed_sample.py in public demo mode. | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x236, 23,589 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |
| DEP_12 | `evidence/deployment/live/screenshots/DEP_12_about_processing_location.png` | 2026-11-30T22:18:30+05:30 | About page: security controls and local vs hosted processing statements. | Public demo mode | `python scripts/deployment_test.py --url <public URL>` | 8. Deployment | Browser screenshot of the running application (Playwright, Chromium) | Captured and verified (980x861, 148,861 bytes) | Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle. |

## Logs, test results, reports and diagrams

| File | Description | Produced by | Report section | Modified | Bytes | Status |
|---|---|---|---|---|---|---|
| `evidence/logs/01_environment_setup_output.txt` | Step 1 environment setup output (Python version, venv, folders) | `Environment setup` | 5. Implementation | 2026-11-30T20:43:24+05:30 | 4,814 | Present |
| `evidence/logs/02_install_dependencies.txt` | pip install -r requirements-dev.txt output | `pip install` | 5. Implementation | 2026-11-30T18:57:48+05:30 | 21,374 | Present |
| `evidence/logs/03_install_chromium.txt` | python -m playwright install chromium output | `playwright install` | 5. Implementation | 2026-11-30T20:43:24+05:30 | 8,723 | Present |
| `evidence/logs/dependency_versions.txt` | Python, platform and pip freeze recorded by run_all_checks.py | `scripts/run_all_checks.py` | 5. Implementation | 2026-11-30T21:12:35+05:30 | 1,017 | Present |
| `evidence/test_results/pytest_run01_initial.txt` | First full pytest run | `python -m pytest -v` | 6. Testing and Results | 2026-11-30T19:17:30+05:30 | 9,121 | Present |
| `evidence/test_results/pytest_latest.txt` | Latest full pytest run | `python -m pytest -v` | 6. Testing and Results | 2026-11-30T21:12:40+05:30 | 11,483 | Present |
| `evidence/test_results/pytest_security_latest.txt` | Latest security test run | `python -m pytest tests/test_security.py -v` | 7. Security Analysis | 2026-11-30T21:12:41+05:30 | 2,144 | Present |
| `evidence/test_results/evaluation_results.md` | Precision/recall/F1 and before/after metrics | `python scripts/evaluate.py` | 6. Testing and Results | 2026-11-30T21:15:14+05:30 | 2,459 | Present |
| `evidence/test_results/evaluation_results.json` | Machine-readable evaluation results | `python scripts/evaluate.py` | 6. Testing and Results | 2026-11-30T21:15:14+05:30 | 5,479 | Present |
| `evidence/test_results/run_all_checks_summary.md` | Final verification summary | `python scripts/run_all_checks.py` | 6. Testing and Results | 2026-11-30T21:15:20+05:30 | 1,877 | Present |
| `evidence/browser_tests/browser_test_results.md` | Latest 25-step Playwright journey | `python scripts/browser_test.py` | 6. Testing and Results | 2026-11-30T21:13:16+05:30 | 2,542 | Present |
| `evidence/browser_tests/browser_test_results.json` | Machine-readable browser test results | `python scripts/browser_test.py` | 6. Testing and Results | 2026-11-30T21:13:16+05:30 | 4,851 | Present |
| `evidence/browser_tests/browser_test_results_run01_failed.md` | First browser run: genuine test-script locator failures (20/25) | `python scripts/browser_test.py` | 5. Implementation | 2026-11-30T19:20:43+05:30 | 5,043 | Present |
| `evidence/comparison/comparison_results.md` | Gitleaks / detect-secrets / SecretShield comparison (experiments A and B) | `python scripts/compare_tools.py` | 3. Background | 2026-11-30T21:12:46+05:30 | 4,228 | Present |
| `evidence/comparison/comparison_results.json` | Machine-readable comparison results | `python scripts/compare_tools.py` | 3. Background | 2026-11-30T21:12:46+05:30 | 11,147 | Present |
| `evidence/reports/secretshield_report_vulnerable_sample_py.json` | Sanitized JSON report downloaded from the running app | `capture_screenshots.py download` | 6. Testing and Results | 2026-11-30T21:13:56+05:30 | 24,436 | Present |
| `evidence/reports/secretshield_report_vulnerable_sample_py.html` | Sanitized HTML report downloaded from the running app | `capture_screenshots.py download` | 6. Testing and Results | 2026-11-30T21:13:57+05:30 | 7,183 | Present |
| `evidence/diagrams/architecture.svg` | Architecture diagram | `python scripts/build_diagrams.py` | 4. Design and Methodology | 2026-11-30T21:15:14+05:30 | 8,778 | Present |
| `evidence/diagrams/threat_model_dataflow.svg` | Data-flow / trust-boundary diagram | `python scripts/build_diagrams.py` | 7. Security Analysis | 2026-11-30T21:15:14+05:30 | 8,251 | Present |
| `evidence/scan_results/cli_false_positive_sample_py.txt` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:42+05:30 | 1,760 | Present |
| `evidence/scan_results/cli_mixed_sample_py.txt` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:42+05:30 | 4,585 | Present |
| `evidence/scan_results/cli_secure_sample_py.txt` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:41+05:30 | 1,123 | Present |
| `evidence/scan_results/cli_vulnerable_config_env.txt` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:42+05:30 | 3,359 | Present |
| `evidence/scan_results/cli_vulnerable_config_json.txt` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:42+05:30 | 4,025 | Present |
| `evidence/scan_results/cli_vulnerable_sample_py.txt` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:41+05:30 | 7,204 | Present |
| `evidence/scan_results/false_positive_sample_py_scan.json` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:42+05:30 | 3,747 | Present |
| `evidence/scan_results/mixed_sample_py_scan.json` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:42+05:30 | 8,852 | Present |
| `evidence/scan_results/secure_sample_py_scan.json` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:41+05:30 | 2,496 | Present |
| `evidence/scan_results/vulnerable_config_env_scan.json` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:42+05:30 | 7,112 | Present |
| `evidence/scan_results/vulnerable_config_json_scan.json` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:42+05:30 | 8,296 | Present |
| `evidence/scan_results/vulnerable_sample_py_scan.json` | CLI scan output / sanitized scan JSON | see file header | - | 2026-11-30T21:12:41+05:30 | 14,027 | Present |
| `evidence/comparison/detect_secrets_experiment_a_sanitized.json` | Sanitized external-tool output | see file header | - | 2026-11-30T21:12:44+05:30 | 3,095 | Present |
| `evidence/comparison/detect_secrets_experiment_b_sanitized.json` | Sanitized external-tool output | see file header | - | 2026-11-30T21:12:45+05:30 | 1,558 | Present |
| `evidence/comparison/gitleaks_experiment_a_sanitized.json` | Sanitized external-tool output | see file header | - | 2026-11-30T21:12:44+05:30 | 1,009 | Present |
| `evidence/comparison/gitleaks_experiment_b_sanitized.json` | Sanitized external-tool output | see file header | - | 2026-11-30T21:12:46+05:30 | 2,748 | Present |
| `evidence/logs/browser_test_run02_output.txt` | Execution log | see file header | - | 2026-11-30T19:23:00+05:30 | 1,921 | Present |
| `evidence/logs/capture_screenshots_run01_output.txt` | Execution log | see file header | - | 2026-11-30T19:30:28+05:30 | 1,594 | Present |
| `evidence/logs/capture_screenshots_run02_output.txt` | Execution log | see file header | - | 2026-11-30T19:33:09+05:30 | 1,593 | Present |
| `evidence/logs/compare_tools_run01_output.txt` | Execution log | see file header | - | 2026-11-30T19:26:10+05:30 | 2,840 | Present |
| `evidence/logs/compare_tools_run02_output.txt` | Execution log | see file header | - | 2026-11-30T19:27:42+05:30 | 4,497 | Present |
| `evidence/logs/run_all_checks_run01_output.txt` | Execution log | see file header | - | 2026-11-30T19:50:52+05:30 | 2,993 | Present |
| `evidence/logs/run_all_checks_run02_final_output.txt` | Execution log | see file header | - | 2026-11-30T20:05:30+05:30 | 2,993 | Present |
| `evidence/logs/run_all_checks_run03_deployment_output.txt` | Execution log | see file header | - | 2026-11-30T21:39:17+05:30 | 3,367 | Present |
| `evidence/logs/streamlit_server_browser_test.log` | Execution log | see file header | - | 2026-11-30T20:41:05+05:30 | 287 | Present |
| `evidence/logs/streamlit_server_run_all_checks.log` | Execution log | see file header | - | 2026-11-30T21:45:55+05:30 | 988 | Present |
| `evidence/logs/streamlit_server_screenshots.log` | Execution log | see file header | - | 2026-11-30T19:31:57+05:30 | 287 | Present |

## Deployment evidence files

| File | Modified | Bytes |
|---|---|---|
| `evidence/deployment/DEPLOYMENT_RECORD.md` | 2026-11-30T22:19:48+05:30 | 1,196 |
| `evidence/deployment/linux/wsl_ubuntu_pytest_output.txt` | 2026-11-30T21:10:10+05:30 | 11,731 |
| `evidence/deployment/live/deployment_test_results.json` | 2026-11-30T22:18:36+05:30 | 12,064 |
| `evidence/deployment/live/deployment_test_results.md` | 2026-11-30T22:18:36+05:30 | 5,874 |
| `evidence/deployment/live/downloads/secretshield_report_vulnerable_sample_py.html` | 2026-11-30T22:18:19+05:30 | 7,183 |
| `evidence/deployment/live/downloads/secretshield_report_vulnerable_sample_py.json` | 2026-11-30T22:18:18+05:30 | 24,436 |
| `evidence/deployment/live/run_console.txt` | 2026-11-30T22:18:36+05:30 | 5,466 |
| `evidence/deployment/live/screenshots/deployment_screenshots_manifest.json` | 2026-11-30T22:18:36+05:30 | 5,820 |
| `evidence/deployment/local_precheck/deployment_test_results.json` | 2026-11-30T21:38:14+05:30 | 10,632 |
| `evidence/deployment/local_precheck/deployment_test_results.md` | 2026-11-30T21:38:14+05:30 | 4,741 |
| `evidence/deployment/local_precheck/downloads/secretshield_report_vulnerable_sample_py.html` | 2026-11-30T21:37:57+05:30 | 7,183 |
| `evidence/deployment/local_precheck/downloads/secretshield_report_vulnerable_sample_py.json` | 2026-11-30T21:37:56+05:30 | 24,436 |
| `evidence/deployment/local_precheck/run_all_checks_precheck_run01_failed_step5.txt` | 2026-11-30T21:15:14+05:30 | 3,086 |
| `evidence/deployment/local_precheck/screenshots/deployment_screenshots_manifest.json` | 2026-11-30T21:38:14+05:30 | 5,940 |
| `evidence/deployment/local_precheck/streamlit_server_public_mode.log` | 2026-11-30T21:45:55+05:30 | 1,015 |
| `evidence/deployment/pre_publication_review.json` | 2026-11-30T21:47:56+05:30 | 42,012 |
| `evidence/deployment/pre_publication_review.md` | 2026-11-30T21:47:56+05:30 | 5,991 |

## Chronological order of image evidence

- 2026-11-30T21:13:21+05:30 - SS_01 - `SS_01_homepage.png`
- 2026-11-30T21:13:22+05:30 - SS_02 - `SS_02_source_code_input.png`
- 2026-11-30T21:13:24+05:30 - SS_03 - `SS_03_vulnerable_sample_loaded.png`
- 2026-11-30T21:13:26+05:30 - SS_04 - `SS_04_vulnerable_scan_results.png`
- 2026-11-30T21:13:28+05:30 - SS_05 - `SS_05_findings_dashboard.png`
- 2026-11-30T21:13:30+05:30 - SS_06 - `SS_06_password_detection.png`
- 2026-11-30T21:13:32+05:30 - SS_07 - `SS_07_api_key_detection.png`
- 2026-11-30T21:13:35+05:30 - SS_08 - `SS_08_token_detection.png`
- 2026-11-30T21:13:38+05:30 - SS_09 - `SS_09_private_key_detection.png`
- 2026-11-30T21:13:41+05:30 - SS_10 - `SS_10_database_url_detection.png`
- 2026-11-30T21:13:43+05:30 - SS_11 - `SS_11_severity_filter.png`
- 2026-11-30T21:13:45+05:30 - SS_12 - `SS_12_masked_credentials.png`
- 2026-11-30T21:13:47+05:30 - SS_13 - `SS_13_remediation_guidance.png`
- 2026-11-30T21:13:49+05:30 - SS_14 - `SS_14_corrected_code_workspace.png`
- 2026-11-30T21:13:51+05:30 - SS_15 - `SS_15_verification_results.png`
- 2026-11-30T21:13:54+05:30 - SS_16 - `SS_16_before_after_comparison.png`
- 2026-11-30T21:13:56+05:30 - SS_23 - `SS_23_security_report.png`
- 2026-11-30T21:13:59+05:30 - SS_24 - `SS_24_report_download.png`
- 2026-11-30T21:14:02+05:30 - SS_17 - `SS_17_secure_code_scan.png`
- 2026-11-30T21:14:06+05:30 - SS_18 - `SS_18_mixed_sample_scan.png`
- 2026-11-30T21:14:09+05:30 - SS_19 - `SS_19_false_positive_test.png`
- 2026-11-30T21:14:13+05:30 - SS_20 - `SS_20_empty_input_validation.png`
- 2026-11-30T21:14:15+05:30 - SS_21 - `SS_21_unsupported_file_validation.png`
- 2026-11-30T21:14:18+05:30 - SS_22 - `SS_22_oversized_input_validation.png`
- 2026-11-30T21:14:20+05:30 - SS_25 - `SS_25_detection_methodology.png`
- 2026-11-30T21:14:21+05:30 - SS_26 - `SS_26_security_controls.png`
- 2026-11-30T21:14:23+05:30 - SS_27 - `SS_27_product_comparison.png`
- 2026-11-30T21:14:28+05:30 - SS_28 - `SS_28_final_application_overview.png`
- 2026-11-30T21:15:15+05:30 - TECH_01 - `TECH_01_environment_setup.png`
- 2026-11-30T21:15:16+05:30 - TECH_02 - `TECH_02_project_structure.png`
- 2026-11-30T21:15:16+05:30 - TECH_03 - `TECH_03_detection_rules.png`
- 2026-11-30T21:15:16+05:30 - TECH_04 - `TECH_04_scanner_implementation.png`
- 2026-11-30T21:15:16+05:30 - TECH_05 - `TECH_05_context_validation.png`
- 2026-11-30T21:15:16+05:30 - TECH_06 - `TECH_06_secret_masking.png`
- 2026-11-30T21:15:16+05:30 - TECH_07 - `TECH_07_input_security_controls.png`
- 2026-11-30T21:15:16+05:30 - TECH_08 - `TECH_08_remediation_engine.png`
- 2026-11-30T21:15:17+05:30 - TECH_09 - `TECH_09_verification_engine.png`
- 2026-11-30T21:15:17+05:30 - TECH_10 - `TECH_10_synthetic_dataset.png`
- 2026-11-30T21:15:17+05:30 - TECH_11 - `TECH_11_cli_vulnerable_scan.png`
- 2026-11-30T21:15:17+05:30 - TECH_12 - `TECH_12_cli_secure_scan.png`
- 2026-11-30T21:15:17+05:30 - TECH_13 - `TECH_13_pytest_results.png`
- 2026-11-30T21:15:17+05:30 - TECH_14 - `TECH_14_security_test_results.png`
- 2026-11-30T21:15:17+05:30 - TECH_15 - `TECH_15_browser_test_results.png`
- 2026-11-30T21:15:18+05:30 - TECH_16 - `TECH_16_evaluation_metrics.png`
- 2026-11-30T21:15:18+05:30 - TECH_17 - `TECH_17_existing_tool_comparison.png`
- 2026-11-30T21:15:18+05:30 - TECH_18 - `TECH_18_architecture_diagram.png`
- 2026-11-30T21:15:18+05:30 - TECH_19 - `TECH_19_threat_model.png`
- 2026-11-30T21:15:19+05:30 - TECH_20 - `TECH_20_sanitized_json_report.png`
- 2026-11-30T21:15:19+05:30 - TECH_21 - `TECH_21_debugging_browser_test_fix.png`
- 2026-11-30T21:37:36+05:30 - DEP_01 - `DEP_01_public_overview.png`
- 2026-11-30T21:37:38+05:30 - DEP_02 - `DEP_02_cloud_privacy_notice.png`
- 2026-11-30T21:37:40+05:30 - DEP_03 - `DEP_03_scan_page_no_code_inputs.png`
- 2026-11-30T21:37:42+05:30 - DEP_04 - `DEP_04_sample_masked_preview.png`
- 2026-11-30T21:37:45+05:30 - DEP_05 - `DEP_05_scan_result.png`
- 2026-11-30T21:37:47+05:30 - DEP_06 - `DEP_06_findings_table.png`
- 2026-11-30T21:37:50+05:30 - DEP_07 - `DEP_07_readonly_workspace.png`
- 2026-11-30T21:37:52+05:30 - DEP_08 - `DEP_08_verification_partial.png`
- 2026-11-30T21:37:55+05:30 - DEP_09 - `DEP_09_verification_secure_reference.png`
- 2026-11-30T21:37:58+05:30 - DEP_10 - `DEP_10_security_report.png`
- 2026-11-30T21:38:04+05:30 - DEP_11 - `DEP_11_mixed_sample_result.png`
- 2026-11-30T21:38:09+05:30 - DEP_12 - `DEP_12_about_processing_location.png`
- 2026-11-30T22:17:55+05:30 - DEP_01 - `DEP_01_public_overview.png`
- 2026-11-30T22:17:57+05:30 - DEP_02 - `DEP_02_cloud_privacy_notice.png`
- 2026-11-30T22:17:58+05:30 - DEP_03 - `DEP_03_scan_page_no_code_inputs.png`
- 2026-11-30T22:18:03+05:30 - DEP_04 - `DEP_04_sample_masked_preview.png`
- 2026-11-30T22:18:05+05:30 - DEP_05 - `DEP_05_scan_result.png`
- 2026-11-30T22:18:08+05:30 - DEP_06 - `DEP_06_findings_table.png`
- 2026-11-30T22:18:11+05:30 - DEP_07 - `DEP_07_readonly_workspace.png`
- 2026-11-30T22:18:14+05:30 - DEP_08 - `DEP_08_verification_partial.png`
- 2026-11-30T22:18:17+05:30 - DEP_09 - `DEP_09_verification_secure_reference.png`
- 2026-11-30T22:18:20+05:30 - DEP_10 - `DEP_10_security_report.png`
- 2026-11-30T22:18:26+05:30 - DEP_11 - `DEP_11_mixed_sample_result.png`
- 2026-11-30T22:18:30+05:30 - DEP_12 - `DEP_12_about_processing_location.png`

## Limitations

- Screenshots are regenerated on every run of the capture scripts; timestamps reflect the latest capture.
- The dataset shown is synthetic. Results are not evidence of real-world accuracy.
- No IDE or desktop screenshots were taken: browser automation cannot capture the Cursor desktop.
