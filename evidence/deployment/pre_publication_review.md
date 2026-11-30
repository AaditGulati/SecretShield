# Pre-publication review (actual execution)

- Executed: 2026-11-30T21:47:56+05:30 by `python scripts/pre_publication_scan.py`
- Commit reviewed: `e0c366b57e7ece3007c6f742574addde48f8f52e`
- Tracked files: 221 (11,496,314 bytes)
- Overall: **PASSED** (0 unclassified items)

Only file names, line numbers and rule names are recorded here; matched values are never stored.

## Excluded content

Checked that no tracked path is a virtual environment, tool binary, cache, compiled file, archive, Streamlit secrets file or `.env` file outside `samples/`: **0 found**.

Largest tracked files:

- `evidence/contact_sheet_screenshots.png` - 852,794 bytes
- `evidence/technical/TECH_13_pytest_results.png` - 415,280 bytes
- `evidence/technical/TECH_19_threat_model.png` - 364,723 bytes
- `evidence/technical/TECH_07_input_security_controls.png` - 308,422 bytes
- `evidence/technical/TECH_01_environment_setup.png` - 266,086 bytes
- `evidence/screenshots/SS_28_final_application_overview.png` - 259,308 bytes
- `evidence/deployment/local_precheck/screenshots/DEP_01_public_overview.png` - 248,865 bytes
- `evidence/screenshots/SS_01_homepage.png` - 246,845 bytes

## Gitleaks (8.30.1, Git history, 1 commit(s), --redact)

Status: executed; 12 findings.

| Classification | Rule | Count |
|---|---|---|
| Deliberately vulnerable synthetic sample (fake, non-functional values) | private-key | 3 |
| Rendered excerpt of a synthetic sample or test file | private-key | 2 |
| Sanitized SecretShield output (masked marker or ******** mask, no raw value) | private-key | 3 |
| Synthetic test fixture | generic-api-key | 3 |
| Synthetic test fixture | private-key | 1 |

## detect-secrets (1.5.0, git-tracked files (detect-secrets default))

Status: executed; 154 findings.

| Classification | Type | Count |
|---|---|---|
| Deliberately vulnerable synthetic sample (fake, non-functional values) | Basic Auth Credentials | 4 |
| Deliberately vulnerable synthetic sample (fake, non-functional values) | Private Key | 3 |
| Deliberately vulnerable synthetic sample (fake, non-functional values) | Secret Keyword | 19 |
| Git commit hash recorded as evidence | Hex High Entropy String | 1 |
| Rendered excerpt of a synthetic sample or test file | Basic Auth Credentials | 2 |
| Rendered excerpt of a synthetic sample or test file | Private Key | 3 |
| Rule/pattern description or example in documentation | Basic Auth Credentials | 2 |
| Rule/pattern description or example in documentation | Private Key | 2 |
| Rule/pattern description or example in documentation | Secret Keyword | 3 |
| SHA-256 hash of an evidence file | Hex High Entropy String | 73 |
| Sanitized SecretShield output (masked marker or ******** mask, no raw value) | Private Key | 12 |
| Sanitized SecretShield output (masked marker or ******** mask, no raw value) | Secret Keyword | 11 |
| Synthetic test fixture | Base64 High Entropy String | 2 |
| Synthetic test fixture | Basic Auth Credentials | 2 |
| Synthetic test fixture | Private Key | 1 |
| Synthetic test fixture | Secret Keyword | 14 |

## Personal information patterns

Patterns: Windows user-profile paths other than `<user>`, Linux home paths, e-mail addresses outside the reserved `.invalid` domain, IPv4 addresses other than 127.0.0.1 / 0.0.0.0.

| File | Line | Pattern | Classification |
|---|---|---|---|
| `evidence/deployment/linux/wsl_ubuntu_pytest_output.txt` | 39 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |
| `evidence/deployment/linux/wsl_ubuntu_pytest_output.txt` | 40 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |
| `evidence/deployment/pre_publication_review.json` | 1150 | E-mail address | GitHub no-reply address |
| `evidence/deployment/pre_publication_review.md` | 83 | E-mail address | GitHub no-reply address |
| `evidence/logs/run_all_checks/pytest.txt` | 28 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |
| `evidence/logs/run_all_checks/pytest.txt` | 29 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |
| `evidence/technical/html/TECH_13_pytest_results.html` | 31 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |
| `evidence/technical/html/TECH_13_pytest_results.html` | 31 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |
| `evidence/test_results/pytest_latest.txt` | 28 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |
| `evidence/test_results/pytest_latest.txt` | 29 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |
| `scripts/pre_publication_scan.py` | 60 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |
| `scripts/pre_publication_scan.py` | 60 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |
| `tests/test_deployment.py` | 36 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |
| `tests/test_deployment.py` | 36 | Non-loopback IPv4 address | Synthetic private-range test address (tests/test_deployment.py parameter) |

## Commit authors

- `AaditGulati <187272634+AaditGulati@users.noreply.github.com>`

## Interpretation

Every secret-scanner hit is in a location that is meant to contain synthetic or already-masked data. The samples are deliberately vulnerable and their values are fake. Test fixtures use invented values. Reports contain only masks such as `********` and `[key material redacted]`. Manifests contain SHA-256 hashes. No real credential, token, key or personal identifier was found in the tracked files.
