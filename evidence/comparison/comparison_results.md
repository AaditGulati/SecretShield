# Comparative Evaluation (actual execution)

Generated: 2026-11-30T21:12:46+05:30

Matching: line-level (file + line); categories ignored because each tool labels them differently

## Experiment A - synthetic samples as written

Dataset: vulnerable_sample.py, secure_sample.py, mixed_sample.py, false_positive_sample.py, vulnerable_config.json, vulnerable_config.env (26 expected secret lines)

| Tool | Version | Status | TP | FP | FN | Precision | Recall | F1 | Seconds |
|---|---|---|---|---|---|---|---|---|---|
| SecretShield | 1.0.0 | EXECUTED | 26 | 1 | 0 | 0.9630 | 1.0000 | 0.9812 | 0.006 |
| detect-secrets | 1.5.0 | EXECUTED | 18 | 7 | 8 | 0.7200 | 0.6923 | 0.7059 | 1.249 |
| Gitleaks | 8.30.1 | EXECUTED | 2 | 0 | 24 | 1.0000 | 0.0769 | 0.1428 | 0.397 |

### Per-file details

#### SecretShield

Command: `scanner.scan_file() for each sample (in-process)`  
Configuration: default 5 rules

| File | TP | FP | FN | Missed lines | Extra lines |
|---|---|---|---|---|---|
| vulnerable_sample.py | 11 | 0 | 0 | - | - |
| secure_sample.py | 0 | 0 | 0 | - | - |
| mixed_sample.py | 6 | 0 | 0 | - | - |
| false_positive_sample.py | 0 | 1 | 0 | - | [30] |
| vulnerable_config.json | 5 | 0 | 0 | - | - |
| vulnerable_config.env | 4 | 0 | 0 | - | - |

#### detect-secrets

Command: `detect-secrets scan <each sample file>`  
Configuration: default plugins and filters

| File | TP | FP | FN | Missed lines | Extra lines |
|---|---|---|---|---|---|
| vulnerable_sample.py | 8 | 0 | 3 | [11, 12, 24] | - |
| secure_sample.py | 0 | 0 | 0 | - | - |
| mixed_sample.py | 4 | 1 | 2 | [28, 36] | [33] |
| false_positive_sample.py | 0 | 6 | 0 | - | [15, 16, 19, 30, 39, 40] |
| vulnerable_config.json | 4 | 0 | 1 | [10] | - |
| vulnerable_config.env | 2 | 0 | 2 | [6, 7] | - |

#### Gitleaks

Command: `gitleaks dir . --report-format json --redact --no-banner --exit-code 0`  
Configuration: default built-in rules (no custom config)

| File | TP | FP | FN | Missed lines | Extra lines |
|---|---|---|---|---|---|
| vulnerable_sample.py | 1 | 0 | 10 | [5, 6, 8, 9, 11, 12, 14, 15, 24, 28] | - |
| secure_sample.py | 0 | 0 | 0 | - | - |
| mixed_sample.py | 0 | 0 | 6 | [15, 16, 25, 28, 36, 39] | - |
| false_positive_sample.py | 0 | 0 | 0 | - | - |
| vulnerable_config.json | 1 | 0 | 4 | [7, 9, 10, 11] | - |
| vulnerable_config.env | 0 | 0 | 4 | [4, 5, 6, 7] | - |

## Experiment B - randomised values (vulnerable_sample.py copy)

vulnerable_sample.py with each secret value replaced by a seeded random string (seed 2026); still synthetic - 11 expected secret lines.

| Tool | Version | Status | TP | FP | FN | Precision | Recall | F1 | Seconds |
|---|---|---|---|---|---|---|---|---|---|
| SecretShield | 1.0.0 | EXECUTED | 11 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.015 |
| detect-secrets | 1.5.0 | EXECUTED | 8 | 0 | 3 | 1.0000 | 0.7273 | 0.8421 | 0.419 |
| Gitleaks | 8.30.1 | EXECUTED | 8 | 0 | 3 | 1.0000 | 0.7273 | 0.8421 | 0.42 |

### Per-file details

#### SecretShield

Command: `scanner.scan_file() for each sample (in-process)`  
Configuration: default 5 rules

| File | TP | FP | FN | Missed lines | Extra lines |
|---|---|---|---|---|---|
| vulnerable_sample.py | 11 | 0 | 0 | - | - |

#### detect-secrets

Command: `detect-secrets scan <each sample file>`  
Configuration: default plugins and filters

| File | TP | FP | FN | Missed lines | Extra lines |
|---|---|---|---|---|---|
| vulnerable_sample.py | 8 | 0 | 3 | [11, 12, 24] | - |

#### Gitleaks

Command: `gitleaks dir . --report-format json --redact --no-banner --exit-code 0`  
Configuration: default built-in rules (no custom config)

| File | TP | FP | FN | Missed lines | Extra lines |
|---|---|---|---|---|---|
| vulnerable_sample.py | 8 | 0 | 3 | [14, 15, 24] | - |

## Caveats

- Tiny synthetic dataset written by the SecretShield author alongside its rules: strongly biased in SecretShield's favour.
- External tools were run with default configuration; tuning could change their results.
- Timings include process start-up for external tools and are not a performance benchmark.
- Ground-truth labels are provisional until reviewed by the student.
