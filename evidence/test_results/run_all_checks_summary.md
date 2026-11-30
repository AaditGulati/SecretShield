# run_all_checks.py - final verification summary

- Started: 2026-11-30T21:12:34+05:30
- Finished: 2026-11-30T21:15:20+05:30
- Overall: **FAILED**

| Step | Status | Exit | Seconds | Log / detail |
|---|---|---|---|---|
| Verify dependencies | PASSED | - | 0 | `evidence/logs/dependency_versions.txt` |
| Unit and integration tests (pytest) | PASSED | 0 | 4.9 | `evidence/logs/run_all_checks/pytest.txt` |
| Security tests (pytest tests/test_security.py) | PASSED | 0 | 0.9 | `evidence/logs/run_all_checks/pytest_security.txt` |
| CLI scans of all synthetic samples | PASSED | 0 | 0.9 | `evidence/logs/run_all_checks/cli_scans.txt` |
| Existing-tool comparison | PASSED | 0 | 3.8 | `evidence/logs/run_all_checks/compare_tools.txt` |
| Start localhost application | PASSED | - | 0 | `http://127.0.0.1:8502 healthy (pid 18556)` |
| Browser test (25-step Playwright journey) | PASSED | 0 | 27.6 | `evidence/logs/run_all_checks/browser_test.txt` |
| Application screenshots (SS_01-SS_28) | PASSED | 0 | 71.5 | `evidence/logs/run_all_checks/screenshots.txt` |
| Stop localhost application | PASSED | - | 0 | `process started by this script terminated` |
| Public demo mode pre-check (17-step journey, DEP_01-DEP_12) | FAILED | 1 | 45.5 | `evidence/logs/run_all_checks/deployment_precheck.txt` |
| Evaluation metrics | PASSED | 0 | 0.2 | `evidence/logs/run_all_checks/evaluate.txt` |
| Diagrams | PASSED | 0 | 0.1 | `evidence/logs/run_all_checks/diagrams.txt` |
| Technical evidence (TECH_01-TECH_21) | PASSED | 0 | 5.1 | `evidence/logs/run_all_checks/tech_evidence.txt` |
| Evidence index, image validation and gallery | PASSED | 0 | 1.5 | `evidence/logs/run_all_checks/evidence_index.txt` |

Detection (all findings): TP 26, FP 1, FN 0, precision 0.963, recall 1.0, F1 0.9812
pytest: 129 passed, 0 failed of 129
Browser journey: 25 passed, 0 failed of 25
