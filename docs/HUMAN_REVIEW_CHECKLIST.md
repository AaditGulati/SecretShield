# Human Review Checklist (student tasks)

The implementation, tests, evidence and documentation were produced with AI assistance (see `docs/AI_USAGE_LOG.md`). Complete these tasks yourself so that you understand the project, can validate it independently and can comply with the course AI-content limit. Tick each item only after you have actually done it, and record what you did in `docs/DEVELOPMENT_LOG.md` and `docs/AI_USAGE_LOG.md`.

## Understand and validate

- [ ] **Review detection patterns.** Read `rules.py`. For each rule SS001-SS005, write one matching and one non-matching example of your own and check them with `python cli.py scan`.
- [ ] **Independently implement or revise selected rules.** For example, re-write the SS005 connection-string regex or add a new name pattern yourself, with your own tests in `tests/test_rules.py`.
- [ ] **Verify the ground-truth labels.** Go through every entry in `samples/ground_truth.json`, compare it with the sample files and change `_meta.status` from `PROVISIONAL` only once you have confirmed or corrected the labels. Then re-run `python scripts/evaluate.py`.
- [ ] **Inspect false positives and false negatives.** Explain why line 30 of `false_positive_sample.py` is reported, and why the MEDIUM-confidence filter turns line 25 of `mixed_sample.py` into a false negative. Find at least one secret pattern SecretShield misses.
- [ ] **Reproduce the scan results.** Run `python -m pytest -v` and `python scripts/run_all_checks.py` on your own machine and compare them with `evidence/test_results/`.
- [ ] **Explain the architecture.** Be able to draw the data flow (`docs/ARCHITECTURE.md`) and describe each module's responsibility without notes.
- [ ] **Verify the security controls.** Try an oversized file, a `.exe`, a binary file and HTML in a filename, and confirm each control in `docs/SECURITY_ANALYSIS.md` behaves as described.
- [ ] **Interpret the evaluation metrics.** Be able to calculate precision, recall and F1 by hand from the TP/FP/FN numbers, and explain why the synthetic dataset favours SecretShield.
- [ ] **Review remediation correctness.** Check that each automatic replacement in the workspace is correct, and explain why the three remaining findings need manual work.
- [ ] **Review the comparison.** Re-run `python scripts/compare_tools.py` and explain the difference between experiments A and B.

## Write and declare

- [ ] **Write the required report sections yourself.** Use `docs/REPORT_EVIDENCE_MAP.md` as a guide to evidence; do not copy these supporting documents as your report.
- [ ] **Write authentic reflections.** These are your own learning, difficulties and decisions; none are provided here.
- [ ] **Verify the references.** Open every link in `docs/REFERENCES.md` and cite in the format your course requires.
- [ ] **Complete accurate contribution statements.** Record who did what, including AI assistance.
- [ ] **Confirm compliance with the AI-content limit.** Check the course's limit (the LMS states the exact figure) and make sure your submission and disclosure follow it.
- [ ] Fill in the student name, SAP ID, batch and team details yourself; they are deliberately not included anywhere.
