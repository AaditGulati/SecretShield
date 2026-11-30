# Presentation Outline (11 slides)

Supporting material for the student to review, adapt and present in their own words. Every number below comes from recorded evidence. No reflections or team details are provided.

| # | Slide | Suggested content | Evidence to show |
|---|---|---|---|
| 1 | Title and team | SecretShield - Explainable Hardcoded Secret Detection and Remediation System; course CSSF4017P, Track D | SS_01 (cropped hero). Team names and IDs to be added by the student |
| 2 | Problem and context | Hardcoded credentials (CWE-798) stay in code and history; beginners need explanation and guided fixes, not only detection | SS_03 (synthetic vulnerable code) |
| 3 | Objectives and scope | 5 rule categories; explain, fix, verify, report; local-only; excluded: repository/history scanning, validity checks, deployment | SS_25 |
| 4 | Course concepts applied | Secure coding, static analysis, input validation, output encoding, data minimisation, threat modelling, security testing | TECH_06, TECH_07 |
| 5 | Design, architecture and threat model | Two front ends over one stdlib engine; trust boundaries; STRIDE risk table | TECH_18, TECH_19 |
| 6 | Implementation | Regex + context filters, confidence (length/entropy), severity, de-duplication, masking, remediation patterns | TECH_03, TECH_05, TECH_08 |
| 7 | Demo, results and evidence | Live demo: vulnerable demo -> findings -> remediation -> rescan -> report. Results: 11 findings (HIGH 7 / MEDIUM 4); automatic fixes 11 -> 3; secure rewrite 11 -> 0; P 0.963 / R 1.000 on the synthetic set; pytest 103/103; browser 25/25 | SS_05, SS_06, SS_14, SS_15, SS_16, SS_23, TECH_13, TECH_16 |
| 8 | Security analysis | Controls and how each was tested; comparison with Gitleaks and detect-secrets (experiments A and B) and why it is biased | SS_12, SS_21, SS_22, SS_27, TECH_14, TECH_17 |
| 9 | Limitations and recommendations | False negatives are the main residual risk; 1 known false positive; synthetic dataset; use mature scanners in CI and rotate exposed credentials | SS_19, `docs/LIMITATIONS.md` |
| 10 | Reflection and key learnings | **Student-authored only** | - |
| 11 | AI-tool disclosure and references | What was AI-generated (`docs/AI_USAGE_LOG.md`), what you validated yourself, key references (CWE-798, OWASP Secrets Management, Gitleaks, detect-secrets) | `docs/REFERENCES.md` |

## Demo script (about 3 minutes)

1. Start the app with `python -m streamlit run app.py --server.address 127.0.0.1` and open http://127.0.0.1:8501 (or show the public demo URL from `docs/DEPLOYMENT.md`; it is limited to the synthetic samples).
2. On Overview, click **Run synthetic vulnerable demo**. Point out the 11 findings and that every value is masked.
3. Expand one finding (F001) and explain severity vs. confidence.
4. On Remediation & Verification: **Apply suggested secure replacements**, then **Run verification rescan**. 3 findings remain; explain why they need manual fixes.
5. Click **Load secure reference version** and rescan: 0 findings. Explain that this "does not prove secure".
6. On Security Report, download the JSON report and show that the values are masked.
