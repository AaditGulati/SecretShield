# Security Analysis

This document covers the security of SecretShield itself. The threats are in `docs/THREAT_MODEL.md` (T01-T13).

## Implemented controls and evidence

| Control | Implementation | Threats | Verification (actual) |
|---|---|---|---|
| Fixed-length masking | `utils.mask_secret`, `Finding.to_dict()` excludes the raw span, `scanner.mask_source` | T02, T03 | `test_findings_never_contain_raw_secrets`, `test_mask_source_hides_detected_values`, `test_cli_output_contains_no_raw_secrets`, browser steps 8 and 19 (0 of 12 known values visible); screenshots SS_12, SS_06-SS_10 |
| Sanitized reports | `reporting.build_report` uses masked exports only, base filename, no source lines | T03 | `test_json_and_html_reports_contain_no_secrets`, `test_report_uses_base_filename_only`, downloaded report checked in browser step 18; TECH_20 |
| Output encoding | `html.escape` for every dynamic value in `app.py` and `reporting.py`; HTML report has no scripts and CSP `default-src 'none'; style-src 'unsafe-inline'` | T07 | `test_html_report_escapes_user_controlled_content`, `test_html_report_has_no_scripts_and_restrictive_csp` |
| Size limit | 1,048,576 bytes, checked before reading files; Streamlit `maxUploadSize = 2`; line truncation at 4,000 characters | T05 | `test_oversized_file_is_rejected_before_reading`, `test_file_at_exact_limit_is_accepted`, `test_oversized_pasted_text_is_rejected`, browser step 22; SS_22 |
| Extension allow-list | `utils.validate_extension` | T05, T06 | `test_unsupported_extension_is_rejected`, `test_cli_rejects_unsupported_file`, browser step 22; SS_21 |
| Binary / encoding checks | NUL-byte check, strict UTF-8 | T06 | `test_binary_file_is_rejected`, `test_invalid_utf8_is_rejected`, `test_malformed_content_does_not_crash` |
| No code execution | Text-only processing; no `eval`, `exec`, `import`, `pickle`, `subprocess` on content | T04 | `test_scanned_code_is_never_executed`, `test_engine_has_no_dangerous_calls` (source inspection) |
| No persistence / no modification | Uploads stay in memory; workspace edits a copy; the CLI writes only an explicit `--output` file and refuses to overwrite the input | T10, T11 | `test_scanning_does_not_modify_or_copy_files`, `test_cli_refuses_to_overwrite_input` |
| No network | The engine makes no network calls | T12 | `test_scanner_makes_no_network_connections` (socket monkeypatch) |
| Localhost only (local mode) | Launch flag `--server.address 127.0.0.1` (all scripts and documented commands); `.streamlit/config.toml`: XSRF protection on, `gatherUsageStats = false`, headless; paste/upload only for loopback clients (`deployment.is_public_demo`) | T12 | Server logs show `127.0.0.1`; `test_non_loopback_client_gets_public_mode`; local browser test 25/25 |
| Public demo mode (hosted) | No paste, upload or editable widgets; `run_public_scan` re-reads the bundled sample; `run_rescan` allow-list; masked previews; mode forced by the `SECRETSHIELD_PUBLIC_DEMO` secret and Community Cloud detection | T13 | `tests/test_deployment.py` (26 tests); `scripts/deployment_test.py` 17-step journey (local pre-check and live URL); DEP_* screenshots |
| Filename sanitising | `utils.safe_filename` strips paths and unsafe characters (maximum 100 characters) | T07 | `test_unusual_filenames_are_sanitized` |
| Conservative remediation | Automatic fixes only for simple single-line patterns; everything else is manual guidance; rescan verification | T10 | `test_apply_fixes_on_vulnerable_sample`, `test_unsupported_pattern_returns_manual_guidance`, browser steps 12-15 |
| Honest result framing | "Zero findings does not prove secure" in UI, CLI and reports; risk score labelled as a heuristic, not CVSS | T09 | SS_17, SS_25, report disclaimer |

## Measured results

- **Security tests:** 20 of 20 passed (`evidence/test_results/pytest_security_latest.txt`). **Full suite:** 129 of 129 passed on Windows and on Linux (`evidence/deployment/linux/`).
- **Browser journey (local mode):** 25 of 25 steps passed, with 0 browser console errors.
- **Public demo mode journey:** results in `evidence/deployment/local_precheck/` (local server) and `evidence/deployment/live/` (public URL).
- **Detection on the synthetic dataset:** 1 false positive and 0 false negatives (all findings). The ground truth is provisional.

## Residual risk

- **False negatives (T09) are the largest residual risk.** The tool cannot recognise:
  - secrets under unsupported names;
  - values split across lines or built at runtime;
  - formats other than the seven supported extensions;
  - encoded or obfuscated values.
- **The editable workspace shows the user's own code unmasked.** This is required for editing, and it stays inside the local session.
- **Reports still disclose variable names, file names and line numbers,** which tell a reader where secrets used to be.
- **There is no authentication,** which is out of scope. Anyone who can reach 127.0.0.1 on this machine can use local mode. If the server address is changed, other machines get only the input-free public demo mode.
- **Hosted demo:** Streamlit Community Cloud forces usage statistics on and XSRF protection off, and keeps its own platform logs. This is acceptable only because public demo mode accepts no visitor input; the hosted copy must never be given a paste or upload feature.
- **The deliberately vulnerable synthetic samples are public** in the GitHub repository and the demo. Every value is fake and non-functional, but they will be flagged by other secret scanners that crawl public code.
- **Dependency (supply-chain) risk** from Streamlit and its transitive packages is not analysed in this prototype.

## Security recommendations

1. Any credential that was ever committed must be treated as compromised. Rotate or revoke it; removing it from the code is not enough.
2. Use a secret manager or protected environment variables in production, and keep `.env` files out of version control (see the `.gitignore` in this repository).
3. Run a mature scanner (for example Gitleaks or detect-secrets) in pre-commit hooks and CI. Use SecretShield to understand and fix individual findings.
4. Run SecretShield locally with `--server.address 127.0.0.1` for real code. Host it only in public demo mode (synthetic samples, no input), as in `docs/DEPLOYMENT.md`.
5. Pin and periodically audit dependencies (`pip freeze` is recorded in `evidence/logs/dependency_versions.txt`).
