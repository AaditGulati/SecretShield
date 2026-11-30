# Browser Test Results (actual execution)

- Executed: 2026-11-30T21:13:16+05:30
- Application URL: http://127.0.0.1:8502
- Browser: Chromium (Playwright), viewport 1440x1000
- Steps: 25 | Passed: 25 | Failed: 0
- Browser console / page errors: 0

| # | Step | Status | Detail | Seconds |
|---|---|---|---|---|
| 1 | Open the application homepage | PASSED | opened http://127.0.0.1:8502 | 2.13 |
| 2 | Navigate to the source-code scanner | PASSED |  | 0.79 |
| 3 | Load the synthetic vulnerable sample | PASSED | 29 lines loaded | 1.27 |
| 4 | Execute the scan | PASSED |  | 0.71 |
| 5 | Confirm findings are rendered | PASSED | 11 findings rendered | 1.47 |
| 6 | Verify finding counts match the backend result | PASSED | UI metrics match backend: {'Total findings': '11', 'High severity': '7', 'Medium severity': '4', 'Low severity': '0'} | 0.04 |
| 7 | Open finding details | PASSED |  | 0.83 |
| 8 | Check masked credentials | PASSED | masks shown; 0 of 12 known synthetic values visible | 0.01 |
| 9 | Apply a severity filter | PASSED | HIGH filter shows 7 rows | 0.71 |
| 10 | Open remediation guidance | PASSED |  | 1.44 |
| 11 | Navigate to the corrected-code workspace | PASSED | original view masked | 0.02 |
| 12 | Apply suggested corrected code | PASSED | automatic replacements applied in workspace | 0.74 |
| 13 | Execute the verification rescan | PASSED |  | 0.75 |
| 14 | Confirm actual before-and-after values | PASSED | before/after/resolved = 11/3/8 | 0.02 |
| 15 | Verify remaining findings are displayed | PASSED | 3 remaining shown after auto-fix; 0 after secure reference | 1.44 |
| 16 | Open the security report | PASSED |  | 0.75 |
| 17 | Download the sanitized JSON report | PASSED | saved secretshield_report_vulnerable_sample_py.json and secretshield_report_vulnerable_sample_py.html | 0.66 |
| 18 | Validate the downloaded report | PASSED | valid JSON; 11 findings; verification after=0 | 0.01 |
| 19 | Verify raw synthetic credentials are absent from the report | PASSED | 0 of 12 known synthetic values in JSON/HTML | 0.01 |
| 20 | Test secure source code | PASSED |  | 2.15 |
| 21 | Test empty input | PASSED |  | 1.45 |
| 22 | Test unsupported file type and oversized input | PASSED | '.exe' rejected; 1,200,000-byte file rejected | 3.53 |
| 23 | Test clear-session functionality | PASSED |  | 0.73 |
| 24 | Open the methodology page | PASSED |  | 0.74 |
| 25 | Confirm the application remains functional throughout | PASSED | all pages reachable; 0 console errors | 3.67 |
