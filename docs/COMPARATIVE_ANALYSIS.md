# Comparative Analysis

## Existing products

| Product | Version evaluated | Official source | Summary from official documentation |
|---|---|---|---|
| Gitleaks | 8.30.1 (official Windows release binary, checksum verified) | https://github.com/gitleaks/gitleaks | Open-source CLI that detects secrets in git repositories, directories and stdin using a large set of regex rules with entropy and allow-lists; supports pre-commit and CI use |
| detect-secrets (Yelp) | 1.5.0 (pip) | https://github.com/Yelp/detect-secrets | Open-source CLI with plugin-based detectors (keyword, high-entropy strings, provider-specific keys), a baseline file and an `audit` workflow for reviewing findings |

Both are mature, widely used tools. SecretShield does **not** aim to replace them.

## Evaluation methodology

| Item | Detail |
|---|---|
| Script | `scripts/compare_tools.py` (run by `scripts/run_all_checks.py`) |
| Matching | Line-level: a tool scores a true positive when it reports any finding on a labelled secret line of the same file. Categories are ignored because each tool names them differently. |
| Ground truth | `samples/ground_truth.json` (provisional) |
| Configuration | All tools used default settings. Gitleaks: `gitleaks dir . --report-format json --redact --no-banner --exit-code 0`. detect-secrets: `detect-secrets scan <files>`. |
| Experiment A | All 6 synthetic samples as written, with 26 expected secret lines |
| Experiment B | A temporary copy of `vulnerable_sample.py` with each secret value replaced by a seeded random string (seed 2026), with 11 expected secret lines. Added after experiment A to test why Gitleaks recall was low. |
| Output handling | External tool output is sanitized before saving (the secret fields are removed). Gitleaks also ran with `--redact`. |

## Actual results (recorded 2026-11-30, `evidence/comparison/comparison_results.md`)

### Experiment A - samples as written

| Tool | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| SecretShield 1.0.0 | 26 | 1 | 0 | 0.9630 | 1.0000 | 0.9812 |
| detect-secrets 1.5.0 | 18 | 7 | 8 | 0.7200 | 0.6923 | 0.7059 |
| Gitleaks 8.30.1 | 2 | 0 | 24 | 1.0000 | 0.0769 | 0.1428 |

### Experiment B - randomised values

| Tool | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| SecretShield 1.0.0 | 11 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| detect-secrets 1.5.0 | 8 | 0 | 3 | 1.0000 | 0.7273 | 0.8421 |
| Gitleaks 8.30.1 | 8 | 0 | 3 | 1.0000 | 0.7273 | 0.8421 |

## Interpretation

- **The numbers favour SecretShield by construction.** The dataset was written by the same (AI) author as the rules, using exactly the patterns the rules target. This is not evidence that SecretShield is more accurate in general, and no such claim is made.
- **Gitleaks' low recall in experiment A was mainly caused by the test data.** The synthetic values contain words such as "demo", "fake" and "test" and have fairly low randomness. When the values were randomised (experiment B), Gitleaks' recall on the same file rose from 1/11 to 8/11. On this file, Gitleaks did not report:
  - the two connection URIs (lines 14-15);
  - the `"Bearer ..."` header literal (line 24).

  These observations come from default rules on one small file and should not be generalised.
- **detect-secrets** behaved the same way in both experiments on the vulnerable file: 8 of 11, missing lines 11, 12 and 24 (two token variables and the Bearer header). In experiment A it also reported six lines that the ground truth labels benign in `false_positive_sample.py`:
  - line 15: an env-var name value;
  - line 16: `"password"` used as a field name;
  - line 19: a reset URL;
  - line 30: the private-key marker check;
  - lines 39 and 40: UI label and prompt strings.

  It also reported `API_KEY_HEADER = "X-API-Key"` in the mixed sample. Under default settings its keyword detector reacts to credential-like names. Its baseline and `audit` workflow exists to triage results like these.
- **SecretShield's one false positive** is the marker-only `startswith("-----BEGIN PRIVATE KEY-----")` check, reported as LOW severity.
- **Timings** include process start-up for the external tools and are not a performance benchmark.

## Intended usability differentiation

| Capability | SecretShield | Gitleaks | detect-secrets |
|---|---|---|---|
| Graphical interface for beginners | Yes (local Streamlit) | CLI-focused | CLI-focused |
| Plain-language risk explanation per finding | Yes | Rule ID / description | Detector type |
| Guided replacement and editable workspace | Yes (simple cases) | No | No |
| Verification rescan with before/after view | Built in | Run again manually | Re-scan / baseline compare |
| Git history scanning | No | Yes | No (scans files; baseline workflow) |
| Rule coverage | 5 rule categories | Large built-in rule set | Many plugins |
| Pre-commit / CI integration | No | Yes | Yes |

SecretShield is intended as a learning-oriented companion (detect, explain, fix, verify, report), not as a replacement for production scanners. A practical recommendation is to use Gitleaks or detect-secrets in CI and SecretShield to understand and fix individual findings.

## Limitations of this comparison

- The dataset is tiny and synthetic, written alongside SecretShield's rules, and the ground truth is provisional.
- Default configurations only; tuned configurations or custom rules could change every result.
- Line-level matching ignores whether the category was correct and whether one tool reported a line several times.
- One run per tool; no statistical significance.
