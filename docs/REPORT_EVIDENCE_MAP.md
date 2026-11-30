# Report Evidence Map

This file maps the project evidence that actually exists to the required report structure. It is **supporting material**, not a report. Every section must be written by the student, and the student's own reflections, contribution statement and identity details are deliberately not provided.

Paths are relative to the repository root. `SS_*` files are in `evidence/screenshots/` and `TECH_*` files are in `evidence/technical/`.

| Report section | Screenshots / images | Source files | Logs and results | Verified results to quote | Concepts to explain | Student must write |
|---|---|---|---|---|---|---|
| Cover page | SS_01 (optional) | - | - | - | - | Title, names, SAP IDs, batch, course details |
| Abstract | SS_28 | - | `evidence/test_results/run_all_checks_summary.md` | 5 rules; 103/103 tests; 25/25 browser steps; P 0.963 / R 1.0 on the provisional synthetic set; 11 -> 0 findings after the secure rewrite | Detect-explain-fix-verify-report | The whole abstract |
| 1. Introduction and problem statement | SS_01 | `docs/PROJECT_OVERVIEW.md` | - | - | CWE-798, why hardcoded credentials persist in history | Motivation in your own words |
| 2. Scope, objectives and ethical boundaries | SS_26 | `docs/PROJECT_OVERVIEW.md` | - | - | Synthetic data only, no execution, masking, localhost | Objectives and scope in your own words |
| 3. Background | SS_27, TECH_17 | `docs/COMPARATIVE_ANALYSIS.md`, `docs/REFERENCES.md` | `evidence/comparison/comparison_results.md` | Experiment A and B tables | How Gitleaks and detect-secrets work (from their docs); why the comparison is biased | Literature/background discussion |
| 4. Design and methodology | SS_25, TECH_03, TECH_05, TECH_18 | `docs/ARCHITECTURE.md`, `docs/METHODOLOGY.md`, `rules.py`, `scanner.py` | - | Rule table, risk formula | Regex rules, context validation, entropy, severity vs. confidence, de-duplication | Design rationale |
| 5. Implementation | SS_02-SS_05, SS_13, SS_14, TECH_01, TECH_02, TECH_04, TECH_06-TECH_08, TECH_21 | all modules, `docs/DEVELOPMENT_LOG.md` | `evidence/logs/01_*`-`03_*`, `dependency_versions.txt` | Module list; genuine debugging record (browser locator bug) | Module responsibilities, masking, input controls, remediation patterns | Implementation narrative, your own changes |
| 6. Testing and results | SS_04-SS_12, SS_15-SS_19, SS_23, SS_24, TECH_09-TECH_16, TECH_20 | `docs/TEST_PLAN.md`, `docs/TEST_RESULTS.md`, `tests/*`, `scripts/evaluate.py` | `evidence/test_results/*`, `evidence/browser_tests/*`, `evidence/scan_results/*` | TP 26 / FP 1 / FN 0; 11 -> 3 (auto, 72.7%) and 11 -> 0 (secure, 100%); pytest 103 passed; browser 25/25 | Precision/recall/F1, ground-truth matching, before/after fingerprint matching | Results discussion, after **validating the ground truth** |
| 7. Security analysis and recommendations | SS_12, SS_20-SS_22, SS_26, TECH_06, TECH_07, TECH_14, TECH_19 | `docs/THREAT_MODEL.md`, `docs/SECURITY_ANALYSIS.md` | `evidence/test_results/pytest_security_latest.txt` | 20/20 security tests | STRIDE, trust boundaries, residual risk (false negatives) | Analysis and recommendations in your own words |
| 8. Limitations and future work | SS_19 | `docs/LIMITATIONS.md` | `evidence/test_results/evaluation_results.md` | 1 FP (marker-only), 1 FN with the MEDIUM filter | Rule-based limits, synthetic dataset bias | Your own assessment |
| 9. Reflection | - | - | - | - | - | **Entirely yours.** No reflections are provided |
| 10. Contribution statement | - | `docs/AI_USAGE_LOG.md` | - | - | - | **Entirely yours.** No contributions are invented |
| 11. AI-tool disclosure | - | `docs/AI_USAGE_LOG.md`, `docs/HUMAN_REVIEW_CHECKLIST.md` | - | - | What the AI generated vs. what you validated | Disclosure statement, following the course policy |
| References and appendix | TECH images, the gallery | `docs/REFERENCES.md`, `evidence/EVIDENCE_INDEX.md` | all of `evidence/` | - | - | Reference formatting; choose the appendix items |

## Figure captions

Captions for every image are in `evidence/EVIDENCE_INDEX.md`, `evidence/screenshots/screenshots_manifest.json` and `evidence/technical/technical_manifest.json`. Describe TECH images as "rendered technical evidence generated from source files and recorded logs", not as IDE or terminal screenshots.
