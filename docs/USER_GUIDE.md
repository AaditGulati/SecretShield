# User Guide

## 1. Environment setup

Requires Python 3.10 or newer.

```bash
python -m venv .venv
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# Linux / macOS
source .venv/bin/activate

python -m pip install -r requirements.txt        # to run the app and CLI
python -m pip install -r requirements-dev.txt    # optional: tests, browser automation, detect-secrets
python -m playwright install chromium            # only needed for browser tests and screenshots
```

## 2. Starting the application

```bash
python -m streamlit run app.py --server.address 127.0.0.1
```

Open http://127.0.0.1:8501. With `--server.address 127.0.0.1` the server listens on localhost only. Stop it with `Ctrl+C` in the terminal. The sidebar shows **Local mode**; this is the only mode in which you can paste or upload your own code.

### Public demo (hosted)

The hosted copy on Streamlit Community Cloud shows **Public demo mode** in the sidebar. It works like the local app, with these differences:

- there is no paste box, filename field or file upload; choose one of the four synthetic samples and select **Scan source code**;
- the corrected-code workspace is read-only (masked); use **Apply suggested secure replacements** or **Load secure reference version**, then **Run verification rescan**;
- processing happens on the hosting server in the United States, not on your computer.

To scan your own code, run SecretShield locally as above.

## 3. Loading demo data

- On **Overview**, click **Run synthetic vulnerable demo**. This loads and scans `samples/vulnerable_sample.py` and opens the findings.
- On **Scan Source Code**, use **Load vulnerable demo sample**, **Load secure demo sample**, **Load mixed sample** or **Load false-positive sample**.

All demo credentials are fake.

## 4. Scanning source code

On **Scan Source Code**, do one of the following, then click **Scan source code**:

- paste code into **Source code** and set **Source filename** (the extension selects the format);
- upload a file under **Upload a source file**.

Limits: `.py .js .json .env .txt .yaml .yml`, a maximum of 1 MB, UTF-8 text. Rejected input shows a red message, and nothing is scanned.

## 5. Understanding findings

The **Findings** page shows the following:

- **Severity** is the potential impact (HIGH, MEDIUM, LOW).
- **Confidence** is how strong the evidence is. For example, `changeme` gets LOW confidence but is still reported.
- **Heuristic risk score:** `min(100, 25 x HIGH + 10 x MEDIUM + 3 x LOW)`. This is not CVSS.
- **Filters:** use the severity buttons and the category filter.
- **Finding details:** expand a finding to see its rule, line and column, masked value, risk and fix.

Detected values are always shown as `********`.

## 6. Reviewing remediation

On **Remediation & Verification**:

1. **Remediation guidance** explains each finding and shows a secure example, a suggested change for that line (when one is supported) and what to do if the credential was ever real.
2. **Corrected-code workspace** is an editable copy; the original is never modified.
   - **Apply suggested secure replacements** rewrites the supported lines.
   - **Reset to original** restores the copy.
   - **Load secure reference version** is only available for the vulnerable demo.
   - You can also edit the code by hand.

## 7. Rescanning

Click **Run verification rescan**. The page shows:

- findings before and after;
- the risk score after;
- resolved, remaining and new findings, and the reduction percentage;
- the remaining and new findings themselves;
- a masked side-by-side view and a unified diff.

A clean rescan means no supported rule matched. It does not prove that the code is secure.

## 8. Exporting reports

On **Security Report**, click **Download sanitized JSON report** or **Download sanitized HTML report**. Reports contain masked values only, plus the verification results, security controls and limitations.

## 9. Command line

```bash
python cli.py scan samples/vulnerable_sample.py
python cli.py scan samples/vulnerable_config.env --json
python cli.py scan samples/mixed_sample.py --output results/mixed.json
```

Exit codes: `0` = no findings, `1` = findings, `2` = error (for example an unsupported or oversized file).

## 10. Reproducing tests and evidence

```bash
python -m pytest -v
python scripts/run_all_checks.py
```

`run_all_checks.py` runs the tests, CLI scans, comparison, browser test, screenshots, evaluation, technical evidence and the evidence index. It starts and stops its own local server.
