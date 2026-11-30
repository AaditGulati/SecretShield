# Browser Test Results (actual execution)

- Executed: 2026-11-30T19:20:43+05:30
- Application URL: http://127.0.0.1:8501
- Browser: Chromium (Playwright), viewport 1440x1000
- Steps: 25 | Passed: 20 | Failed: 5
- Browser console / page errors: 0

| # | Step | Status | Detail | Seconds |
|---|---|---|---|---|
| 1 | Open the application homepage | PASSED | opened http://127.0.0.1:8501 | 2.15 |
| 2 | Navigate to the source-code scanner | FAILED | AssertionError: paste box missing | 0.73 |
| 3 | Load the synthetic vulnerable sample | FAILED | Error: Locator.input_value: Error: strict mode violation: get_by_label("Source code") resolved to 2 elements:
    1) <input title="" value="1" tabindex="0" type="radio" data-react-aria-pressable="true" name="react-aria4316979686-:rb:"/> aka get_by_role("radio", name="Scan Source Code")
    2) <textarea rows="3" id=":r15:" aria-label="Source code" class="st-emotion-cache-iq7moz elm3lkv2" placeholder="Paste source code here, or load a demo sample from the right-hand panel."># SecretShield synthetic test file - vulnerable_s…</textarea> aka get_by_role("textbox", name="Source code")

Call log:
  - waiting for get_by_label("Source code")
 | 1.41 |
| 4 | Execute the scan | PASSED |  | 0.7 |
| 5 | Confirm findings are rendered | PASSED | 11 findings rendered | 0.99 |
| 6 | Verify finding counts match the backend result | PASSED | UI metrics match backend: {'Total findings': '11', 'High severity': '7', 'Medium severity': '4', 'Low severity': '0'} | 0.03 |
| 7 | Open finding details | PASSED |  | 0.73 |
| 8 | Check masked credentials | PASSED | masks shown; 0 of 12 known synthetic values visible | 0.01 |
| 9 | Apply a severity filter | PASSED | HIGH filter shows 7 rows | 0.71 |
| 10 | Open remediation guidance | PASSED |  | 1.45 |
| 11 | Navigate to the corrected-code workspace | PASSED | original view masked | 0.02 |
| 12 | Apply suggested corrected code | FAILED | Error: Locator.input_value: Error: strict mode violation: get_by_label("Corrected code workspace") resolved to 2 elements:
    1) <button type="button" class="st-emotion-cache-98x40 ef3bkur0" aria-label="Help for Corrected code workspace">…</button> aka get_by_role("button", name="Help for Corrected code")
    2) <textarea rows="3" id=":r52:" placeholder="" aria-label="Corrected code workspace" class="st-emotion-cache-tydqtr elm3lkv2"># SecretShield synthetic test file - vulnerable_s…</textarea> aka get_by_role("textbox", name="Corrected code workspace")

Call log:
  - waiting for get_by_label("Corrected code workspace")
 | 0.74 |
| 13 | Execute the verification rescan | PASSED |  | 0.71 |
| 14 | Confirm actual before-and-after values | PASSED | before/after/resolved = 11/3/8 | 0.01 |
| 15 | Verify remaining findings are displayed | PASSED | 3 remaining shown after auto-fix; 0 after secure reference | 1.45 |
| 16 | Open the security report | PASSED |  | 0.77 |
| 17 | Download the sanitized JSON report | PASSED | saved secretshield_report_vulnerable_sample_py.json and secretshield_report_vulnerable_sample_py.html | 1.24 |
| 18 | Validate the downloaded report | PASSED | valid JSON; 11 findings; verification after=0 | 0.01 |
| 19 | Verify raw synthetic credentials are absent from the report | PASSED | 0 of 12 known synthetic values in JSON/HTML | 0.01 |
| 20 | Test secure source code | PASSED |  | 2.65 |
| 21 | Test empty input | FAILED | Error: Locator.fill: Error: strict mode violation: get_by_label("Source code") resolved to 2 elements:
    1) <input title="" value="1" tabindex="0" type="radio" data-react-aria-pressable="true" name="react-aria4316979686-:rb:"/> aka get_by_role("radio", name="Scan Source Code")
    2) <textarea rows="3" id=":r6o:" aria-label="Source code" class="st-emotion-cache-iq7moz elm3lkv2" placeholder="Paste source code here, or load a demo sample from the right-hand panel."># SecretShield synthetic test file - secure_sampl…</textarea> aka get_by_role("textbox", name="Source code")

Call log:
  - waiting for get_by_label("Source code")
 | 0.02 |
| 22 | Test unsupported file type and oversized input | PASSED | '.exe' rejected; 1,200,000-byte file rejected | 3.51 |
| 23 | Test clear-session functionality | FAILED | Error: Locator.input_value: Error: strict mode violation: get_by_label("Source code") resolved to 2 elements:
    1) <input title="" value="1" tabindex="0" type="radio" data-react-aria-pressable="true" name="react-aria4316979686-:rb:"/> aka get_by_role("radio", name="Scan Source Code")
    2) <textarea rows="3" id=":r74:" aria-label="Source code" class="st-emotion-cache-iq7moz elm3lkv2" placeholder="Paste source code here, or load a demo sample from the right-hand panel."></textarea> aka get_by_role("textbox", name="Source code")

Call log:
  - waiting for get_by_label("Source code")
 | 0.73 |
| 24 | Open the methodology page | PASSED |  | 0.73 |
| 25 | Confirm the application remains functional throughout | PASSED | all pages reachable; 0 console errors | 3.52 |
