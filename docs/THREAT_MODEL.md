# SecretShield Threat Model

Scope: the SecretShield prototype itself (Streamlit UI, CLI, scanning engine, remediation, reporting) running on a single local machine, plus the synthetic-sample-only public demo hosted on Streamlit Community Cloud (trust boundary 4, T13). Method: asset and trust-boundary identification, STRIDE categorisation and a qualitative risk table. Likelihood and impact ratings are design-time engineering judgements, not measured probabilities.

Diagram: `evidence/diagrams/threat_model_dataflow.svg` (rendered evidence: `evidence/technical/TECH_19_threat_model.png`).

## Assets

| Asset | Why it matters |
|---|---|
| Credentials inside scanned code | The scanner deliberately reads them; leaking them through SecretShield would recreate the problem it is meant to solve. |
| Scan results and reports | Contain file names, variable names and line numbers that point to weak spots. |
| The user's machine | Uploaded content must never be able to execute or exhaust resources. |
| Trust in the result | A misleading "0 findings" or a broken automatic fix gives false confidence. |

## Trust boundaries

1. **Untrusted input → SecretShield process.** Pasted text, uploaded files and CLI paths are untrusted. Everything crosses `utils.py` validation (extension allow-list, 1 MB limit, NUL/binary check, strict UTF-8) before it reaches the scanner.
2. **SecretShield process → presentation and exports.** Detected values cross this boundary only in masked form (`Finding.to_dict()` excludes the raw span), and all text is HTML-escaped.
3. **Local machine → network.** In local mode the server is started with `--server.address 127.0.0.1`, telemetry is disabled and the engine makes no network calls. Paste and upload are offered only to loopback clients (`deployment.py`).
4. **Public internet → hosted demo (Streamlit Community Cloud).** Anyone can reach the hosted copy, which runs on a third-party server in the US whose platform enables usage statistics and disables XSRF protection. Across this boundary SecretShield accepts **no code**: public demo mode has no paste box, upload or editable workspace. The scan re-reads a bundled synthetic sample on the server, and the rescan accepts only built-in versions (T13).

## STRIDE summary

| STRIDE | Relevant threats | Main controls |
|---|---|---|
| Spoofing | Another host reaching the local app (T12); untrusted visitors of the hosted demo (T13) | Localhost binding, loopback-only full mode, XSRF protection (local); input-free public demo mode (hosted) |
| Tampering | Malicious content, unsafe automatic edits (T04, T10) | Text-only processing, edits on an in-memory copy, user review and rescan |
| Repudiation | Not applicable to a single-user local tool | - |
| Information disclosure | Secret leakage via UI, CLI, reports or storage (T01, T02, T03, T11) | Fixed-length masking, sanitized exports, no persistence |
| Denial of service | Oversized, binary or pathological input (T05, T06) | Size limits before reading, bounded regexes, line truncation |
| Elevation of privilege | Code execution or script injection (T04, T07) | No eval/exec/import of scanned code, HTML escaping, CSP in report |

## Risk table

| ID | Threat | Affected component | Potential impact | Likelihood | Risk | Implemented control | Verification method | Residual risk |
|---|---|---|---|---|---|---|---|---|
| T01 | Accidental credential exposure in source code (the problem being addressed) | User's source code | High - unauthorised access with a legitimate credential | High | High | Rules SS001-SS005, plain-language risk explanation, remediation and rotation advice | `test_each_category_is_detected`, `scripts/evaluate.py` metrics | Medium - secrets in unsupported formats or names are missed |
| T02 | Secret leakage through scanner output (UI, CLI) | `scanner.py`, `app.py`, `cli.py` | High | Medium | High | Fixed 8-character mask, raw span kept internal, `mask_source` for code views | `test_findings_never_contain_raw_secrets`, `test_cli_output_contains_no_raw_secrets`, `test_mask_source_hides_detected_values`, browser step 8 "Check masked credentials" | Low - the editable workspace deliberately shows the user's own code in their session |
| T03 | Secret leakage through downloaded reports | `reporting.py` | High | Medium | High | Reports built only from masked exports; no source lines; base filename only | `test_json_and_html_reports_contain_no_secrets`, `test_report_uses_base_filename_only`, browser steps 18-19 (downloaded report validated, 0 known synthetic values present) | Low - variable names and line numbers are still disclosed |
| T04 | Malicious uploaded source code (execution) | `scanner.py`, `utils.py` | Critical | Low | Medium | Input treated as text; no `eval`, `exec`, `import`, `pickle` or `shell=True` | `test_scanned_code_is_never_executed`, `test_engine_has_no_dangerous_calls` | Low |
| T05 | Oversized input causing resource exhaustion | `utils.py`, `app.py`, Streamlit upload | Medium | Medium | Medium | 1,048,576-byte limit checked before reading, `maxUploadSize = 2`, 4,000-character line truncation, bounded regex quantifiers | `test_oversized_file_is_rejected_before_reading`, `test_file_at_exact_limit_is_accepted`, `test_regex_performance_on_pathological_input`, browser step 22 | Low - a 1 MB file is still processed in memory |
| T06 | Malformed or binary input | `utils.py` | Low | Medium | Low | NUL-byte check, strict UTF-8 decoding, controlled `ScanError` messages | `test_binary_file_is_rejected`, `test_invalid_utf8_is_rejected`, `test_malformed_content_does_not_crash` | Low - UTF-16 files are rejected instead of scanned |
| T07 | HTML or script injection through user-controlled content | `app.py`, `reporting.py` | Medium | Medium | Medium | `html.escape` on every dynamic value, filename sanitising, script-free HTML report with restrictive CSP | `test_html_report_escapes_user_controlled_content`, `test_html_report_has_no_scripts_and_restrictive_csp`, `test_unusual_filenames_are_sanitized` | Low - future UI changes must keep escaping |
| T08 | False-positive findings | `rules.py`, `scanner.py` | Low - wasted review time | Medium | Low | Context validation, placeholder and env-reference filters, non-secret name suffixes, confidence levels | `scripts/evaluate.py` (FP count and items), false-positive sample | Medium - rule-based heuristics cannot understand intent |
| T09 | False-negative findings | `rules.py` | High - false sense of security | Medium | High | Zero-finding caveat in UI and reports, documented limitations | `scripts/evaluate.py`, `scripts/compare_tools.py` experiments | High for unsupported patterns (multi-line strings, runtime-built values, other formats) |
| T10 | Improper automated remediation | `remediation.py` | Medium - broken code or false confidence | Medium | Medium | Automatic replacements only for simple single-line patterns; everything else is manual guidance; edits apply to a copy; verification rescan | `test_apply_fixes_on_vulnerable_sample`, `test_unsupported_pattern_returns_manual_guidance`, verification step | Medium - a rescan does not prove the program still works |
| T11 | Accidental persistent storage of code or secrets | `app.py`, `cli.py` | Medium | Low | Low | In-memory session only; uploads never written; CLI writes only an explicit `--output` file and refuses to overwrite the input | `test_scanning_does_not_modify_or_copy_files`, `test_cli_refuses_to_overwrite_input` | Low - user-saved downloads are outside SecretShield's control |
| T12 | Unintended external exposure of the local application | Streamlit server configuration, `deployment.py` | High | Low | Medium | Launch flag `--server.address 127.0.0.1` (used by every script and documented command); full input features only for loopback clients, so a server started without the flag still gives other machines the input-free public demo mode; XSRF protection, telemetry off, headless | Recorded server logs show `127.0.0.1`; `test_non_loopback_client_gets_public_mode`; browser test (loopback, local mode, 25/25) | Low - `st.context.ip_address` is derived from the TCP peer; a local reverse proxy would make remote clients look like loopback. No authentication (out of scope). |
| T13 | Visitors submitting real code or secrets to the hosted demo; abuse of the public instance | `app.py` public demo mode, Streamlit Community Cloud | High - third-party processing of someone's real credentials | Medium (without controls) | High | Public demo mode is forced by the `SECRETSHIELD_PUBLIC_DEMO` secret and by Community Cloud detection, and cannot be turned off by a visitor. No paste, upload or editable widgets are rendered. `run_public_scan` ignores session text and re-reads the bundled sample, rejecting unknown names. `run_rescan` accepts only the original sample, `apply_fixes` output or `secure_sample.py`. All displayed code is masked. The privacy text states that processing happens on the cloud server | `tests/test_deployment.py` (no inputs rendered, injected session text ignored, tampered sample name rejected, rescan allow-list, no raw values on any page); `scripts/deployment_test.py` against the local public-mode server and the live URL | Low - the platform's own logging and usage statistics are outside SecretShield's control; the deliberately vulnerable synthetic samples are public (fake values only) |

## Residual risk statement

The controls reduce but do not eliminate these risks. The most significant residual risk is **T09 (false negatives)**: SecretShield recognises five rule categories through regular expressions and context checks, so a zero-finding result never proves that code is free of secrets.
