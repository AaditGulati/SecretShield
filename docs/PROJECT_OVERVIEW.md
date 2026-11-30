# Project Overview - SecretShield

**SecretShield - Explainable Hardcoded Secret Detection and Remediation System.** Academic prototype for course CSSF4017P, Track D (Unit IV, CO4).

## Product description

SecretShield scans source code for hardcoded credentials and supports five steps:

- **Detect:** passwords, API keys, tokens, private keys and database connection strings.
- **Explain:** each finding's risk in plain language.
- **Fix:** secure replacements in a copy of the code.
- **Verify:** a rescan with a before/after comparison.
- **Report:** a sanitized JSON or HTML report.

It runs entirely on the local machine.

## Problem statement

Developers, especially beginners, often write credentials directly into code. Once that code is shared or committed, anyone with access to it can use those credentials, and they stay in version-control history. This weakness is CWE-798 (Use of Hard-coded Credentials). Existing scanners such as Gitleaks and detect-secrets are mature, but they are mainly command-line tools for detection. Beginners also need to understand why a finding matters, how to fix it and how to confirm that the fix worked.

## Target users

Students and junior developers learning secure coding; instructors demonstrating CWE-798.

## Objectives

1. Detect five categories of hardcoded secrets with exact line numbers.
2. Reduce false positives through context validation, placeholder filtering and confidence levels.
3. Explain each finding in plain language and give secure, language-specific remediation.
4. Let the user correct a copy of the code and verify the result with a rescan.
5. Never reveal detected values in any output.
6. Evaluate the tool honestly on a labelled synthetic dataset and against existing tools.

## Course mapping

| Concept | Where it appears |
|---|---|
| Secure coding / CWE-798 | Rules SS001-SS005, remediation guidance |
| Static analysis | Line-by-line regex and context analysis without execution |
| Input validation and DoS limits | `utils.py` controls, threat model T05/T06 |
| Output encoding (XSS prevention) | HTML escaping and CSP in UI and reports (T07) |
| Data minimisation and privacy | Masking, no persistence, localhost-only local mode, input-free public demo mode (T02/T03/T11/T12/T13) |
| Threat modelling | `docs/THREAT_MODEL.md` (STRIDE + risk table) |
| Security testing and evaluation | pytest security tests, Playwright journey, precision/recall, tool comparison |

## Scope

In scope:

- single-file scanning of `.py .js .json .env .txt .yaml .yml`;
- the Streamlit UI and CLI;
- remediation for simple patterns and a verification rescan;
- sanitized reports;
- the synthetic dataset and its evaluation.

Excluded:

- repository-wide or Git history scanning;
- checking whether credentials are valid;
- authentication, databases, Docker or cloud deployment;
- runtime LLM calls and machine-learning models;
- automatic changes to original files.

## Ethical boundaries

- Only synthetic, non-functional credentials are used. Every sample file is labelled as fake.
- Scanned code is never executed or sent over the network. Detected values never appear in reports or logs.
- The tool scans only what the user explicitly provides. It does not touch credential stores, browser data, environment secrets or unrelated repositories.
- Results are presented as heuristic. Zero findings never means "secure".
- AI assistance is disclosed in `docs/AI_USAGE_LOG.md`. Ground-truth labels are provisional until the student validates them.
