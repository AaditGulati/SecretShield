# SecretShield Evaluation Results (actual measurement)

Generated: 2026-11-30T21:15:14+05:30

> Limited synthetic dataset written alongside the rules; results are not evidence of production-grade accuracy.

Ground-truth labels are provisional until reviewed by the student (samples/ground_truth.json).

## Detection metrics - all findings

| Sample | Expected | Reported | TP | FP | FN | FP items | FN items |
|---|---|---|---|---|---|---|---|
| vulnerable_sample.py | 11 | 11 | 11 | 0 | 0 | - | - |
| secure_sample.py | 0 | 0 | 0 | 0 | 0 | - | - |
| mixed_sample.py | 6 | 6 | 6 | 0 | 0 | - | - |
| false_positive_sample.py | 0 | 1 | 0 | 1 | 0 | line 30 SS004 | - |
| vulnerable_config.json | 5 | 5 | 5 | 0 | 0 | - | - |
| vulnerable_config.env | 4 | 4 | 4 | 0 | 0 | - | - |

- True positives: 26
- False positives: 1
- False negatives: 0
- Precision = TP / (TP + FP) = 0.9630
- Recall = TP / (TP + FN) = 1.0000
- F1 = 2PR / (P + R) = 0.9812
- Labelled benign lines: 48, of which flagged: 1

## Detection metrics - confidence >= MEDIUM

| Sample | Expected | Reported | TP | FP | FN | FP items | FN items |
|---|---|---|---|---|---|---|---|
| vulnerable_sample.py | 11 | 11 | 11 | 0 | 0 | - | - |
| secure_sample.py | 0 | 0 | 0 | 0 | 0 | - | - |
| mixed_sample.py | 6 | 5 | 5 | 0 | 1 | - | line 25 SS001 |
| false_positive_sample.py | 0 | 1 | 0 | 1 | 0 | line 30 SS004 | - |
| vulnerable_config.json | 5 | 5 | 5 | 0 | 0 | - | - |
| vulnerable_config.env | 4 | 4 | 4 | 0 | 0 | - | - |

- True positives: 25
- False positives: 1
- False negatives: 1
- Precision = TP / (TP + FP) = 0.9615
- Recall = TP / (TP + FN) = 0.9615
- F1 = 2PR / (P + R) = 0.9615
- Labelled benign lines: 48, of which flagged: 1

## Before and after remediation (vulnerable_sample.py)

| Scenario | Before | After | Resolved | Remaining | New | Reduction | Risk before | Risk after |
|---|---|---|---|---|---|---|---|---|
| Secure rewrite (secure_sample.py) | 11 | 0 | 11 | 0 | 0 | 100.0% | 100 | 0 |
| Automatic replacements only | 11 | 3 | 8 | 3 | 0 | 72.7% | 100 | 60 |

Automatic replacements applied: 8; findings needing manual changes: 3 (rules: SS001, SS003, SS004).

## Automated test counts

- pytest: 129 collected results - 129 passed, 0 failed, 0 errors (`129 passed`, source evidence/test_results/pytest_latest.txt)
- Browser (Playwright) journey: 25 steps - 25 passed, 0 failed (executed 2026-11-30T21:13:16+05:30)
