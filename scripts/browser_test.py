"""End-to-end browser test of the live SecretShield Streamlit app.

Runs the full user journey in Chromium (Playwright) against the real app on
127.0.0.1 and checks the UI against the backend engine's own results.

    python scripts/browser_test.py            # starts its own local server
    python scripts/browser_test.py --url URL  # uses an already running app

Results: evidence/browser_tests/browser_test_results.{json,md}
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from browser_helpers import EVIDENCE, ROOT, VIEWPORT, StreamlitServer, click_button, main_text, metric_value, navigate, open_app, textbox, wait_idle  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from remediation import apply_fixes, compare_scans  # noqa: E402
from scanner import generate_summary, scan_file, scan_text  # noqa: E402

OUT = EVIDENCE / "browser_tests"
SAMPLES = ROOT / "samples"
sys.path.insert(0, str(ROOT / "tests"))
from conftest import VULNERABLE_SECRETS  # noqa: E402


class Journey:
    def __init__(self, page):
        self.page = page
        self.results: list[dict] = []

    def step(self, number: int, name: str, func) -> None:
        start = time.perf_counter()
        try:
            detail = func() or ""
            status = "PASSED"
        except Exception as exc:  # record and continue with the next step
            status, detail = "FAILED", f"{type(exc).__name__}: {exc}"
            traceback.print_exc()
        self.results.append({"step": number, "name": name, "status": status, "detail": detail,
                             "seconds": round(time.perf_counter() - start, 2)})
        print(f"[{status}] {number:02d} {name} {('- ' + detail) if detail else ''}")


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run(url: str) -> dict:
    OUT.mkdir(parents=True, exist_ok=True)
    downloads = OUT / "downloads"
    downloads.mkdir(exist_ok=True)
    vulnerable = scan_file(SAMPLES / "vulnerable_sample.py")
    vuln_summary = generate_summary(vulnerable.findings)
    vuln_code = (SAMPLES / "vulnerable_sample.py").read_text(encoding="utf-8")
    fixed = scan_text(apply_fixes(vuln_code, vulnerable.findings)["code"], "vulnerable_sample.py")
    partial = compare_scans(vulnerable, fixed)

    console: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport=VIEWPORT, accept_downloads=True)
        page = context.new_page()
        page.on("console", lambda m: console.append(f"{m.type}: {m.text}") if m.type == "error" else None)
        page.on("pageerror", lambda exc: console.append(f"pageerror: {exc}"))
        j = Journey(page)

        def s1():
            open_app(page, url)
            check(page.get_by_text("Run synthetic vulnerable demo").count() > 0, "demo button missing")
            return f"opened {url}"
        j.step(1, "Open the application homepage", s1)

        def s2():
            navigate(page, "Scan Source Code")
            check(page.get_by_text("Upload a source file").count() > 0, "uploader missing")
            check(textbox(page, "Source code").count() == 1, "paste box missing")
        j.step(2, "Navigate to the source-code scanner", s2)

        def s3():
            click_button(page, "Load vulnerable demo sample")
            value = textbox(page, "Source code").input_value()
            check("vulnerable_sample.py" in value, "sample not loaded into paste box")
            check(textbox(page, "Source filename").input_value() == "vulnerable_sample.py", "filename not set")
            return f"{len(value.splitlines())} lines loaded"
        j.step(3, "Load the synthetic vulnerable sample", s3)

        def s4():
            click_button(page, "Scan source code")
            page.locator(".st-key-scan_result").wait_for(timeout=15000)
        j.step(4, "Execute the scan", s4)

        def s5():
            click_button(page, "Open findings dashboard")
            rows = page.locator(".st-key-findings_table table tr").count() - 1
            check(rows == len(vulnerable.findings), f"table shows {rows} rows")
            return f"{rows} findings rendered"
        j.step(5, "Confirm findings are rendered", s5)

        def s6():
            got = {label: metric_value(page, label) for label in ("Total findings", "High severity", "Medium severity", "Low severity")}
            want = {"Total findings": str(vuln_summary["total_findings"]), "High severity": str(vuln_summary["by_severity"]["HIGH"]),
                    "Medium severity": str(vuln_summary["by_severity"]["MEDIUM"]), "Low severity": str(vuln_summary["by_severity"]["LOW"])}
            check(got == want, f"UI {got} != backend {want}")
            check(metric_value(page, "Heuristic risk score") == f"{vuln_summary['risk_score']}/100", "risk score mismatch")
            return f"UI metrics match backend: {got}"
        j.step(6, "Verify finding counts match the backend result", s6)

        def s7():
            page.locator('[data-testid="stExpander"] summary').filter(has_text="F001 ·").click()
            wait_idle(page)
            check(page.get_by_text("Why it is risky").first.is_visible(), "details not visible")
        j.step(7, "Open finding details", s7)

        def s8():
            text = main_text(page)
            check("********" in text, "mask not shown")
            leaked = [s for s in VULNERABLE_SECRETS if s in text]
            check(not leaked, f"raw values visible: {len(leaked)}")
            return "masks shown; 0 of %d known synthetic values visible" % len(VULNERABLE_SECRETS)
        j.step(8, "Check masked credentials", s8)

        def s9():
            page.locator('[data-testid="stButtonGroup"]').get_by_text("HIGH", exact=True).click()
            wait_idle(page)
            high = vuln_summary["by_severity"]["HIGH"]
            check(page.get_by_text(f"Findings table ({high} of {len(vulnerable.findings)} shown)").count() == 1, "filter not applied")
            rows = page.locator(".st-key-findings_table table tr").count() - 1
            check(rows == high, f"{rows} rows after filter")
            return f"HIGH filter shows {rows} rows"
        j.step(9, "Apply a severity filter", s9)

        def s10():
            page.locator('[data-testid="stButtonGroup"]').get_by_text("All", exact=True).click()
            wait_idle(page)
            page.locator('[data-testid="stExpander"]').filter(has_text="F001 ·").get_by_role("button", name="Open remediation guidance").click()
            wait_idle(page)
            check(page.get_by_text("1 · Remediation guidance").count() == 1, "remediation page not shown")
            check(page.get_by_text("Why it is dangerous").first.is_visible(), "guidance not expanded")
        j.step(10, "Open remediation guidance", s10)

        def s11():
            check(page.get_by_text("2 · Corrected-code workspace").count() == 1, "workspace missing")
            original = page.locator(".st-key-workspace [data-testid='stCode']").first.inner_text()
            leaked = [s for s in VULNERABLE_SECRETS if s in original]
            check(not leaked, "masked original view leaks values")
            return "original view masked"
        j.step(11, "Navigate to the corrected-code workspace", s11)

        def s12():
            click_button(page, "Apply suggested secure replacements")
            value = textbox(page, "Corrected code workspace").input_value()
            check('os.getenv("DB_PASSWORD")' in value and "import os" in value, "replacements not applied")
            return "automatic replacements applied in workspace"
        j.step(12, "Apply suggested corrected code", s12)

        def s13():
            click_button(page, "Run verification rescan")
            page.locator(".st-key-verification").wait_for(timeout=15000)
        j.step(13, "Execute the verification rescan", s13)

        def s14():
            got = (metric_value(page, "Findings before"), metric_value(page, "Findings after"), metric_value(page, "Resolved"))
            want = (str(partial["before_total"]), str(partial["after_total"]), str(partial["resolved_count"]))
            check(got == want, f"UI {got} != backend {want}")
            return f"before/after/resolved = {'/'.join(got)}"
        j.step(14, "Confirm actual before-and-after values", s14)

        def s15():
            rows = page.locator(".st-key-comparison .ss-remaining table tr").count() - 1
            check(rows == partial["remaining_count"], f"{rows} remaining rows, backend {partial['remaining_count']}")
            click_button(page, "Load secure reference version")
            click_button(page, "Run verification rescan")
            check(metric_value(page, "Findings after") == "0", "secure reference still has findings")
            return f"{rows} remaining shown after auto-fix; 0 after secure reference"
        j.step(15, "Verify remaining findings are displayed", s15)

        def s16():
            navigate(page, "Security Report")
            check(page.get_by_text("Download sanitized JSON report").count() == 1, "download button missing")
        j.step(16, "Open the security report", s16)

        state = {}

        def s17():
            with page.expect_download(timeout=20000) as info:
                page.get_by_role("button", name="Download sanitized JSON report").click()
            path = downloads / info.value.suggested_filename
            info.value.save_as(path)
            state["json"] = path
            with page.expect_download(timeout=20000) as info:
                page.get_by_role("button", name="Download sanitized HTML report").click()
            path_html = downloads / info.value.suggested_filename
            info.value.save_as(path_html)
            state["html"] = path_html
            return f"saved {path.name} and {path_html.name}"
        j.step(17, "Download the sanitized JSON report", s17)

        def s18():
            data = json.loads(state["json"].read_text(encoding="utf-8"))
            check(data["summary"]["total_findings"] == len(vulnerable.findings), "report total mismatch")
            check(data["verification"]["after_total"] == 0, "verification not included")
            check(len(data["findings"]) == len(vulnerable.findings), "findings list mismatch")
            return f"valid JSON; {len(data['findings'])} findings; verification after={data['verification']['after_total']}"
        j.step(18, "Validate the downloaded report", s18)

        def s19():
            texts = state["json"].read_text(encoding="utf-8") + state["html"].read_text(encoding="utf-8")
            leaked = [s for s in VULNERABLE_SECRETS if s in texts]
            check(not leaked, f"{len(leaked)} raw values found in reports")
            return f"0 of {len(VULNERABLE_SECRETS)} known synthetic values in JSON/HTML"
        j.step(19, "Verify raw synthetic credentials are absent from the report", s19)

        def s20():
            navigate(page, "Scan Source Code")
            click_button(page, "Load secure demo sample")
            click_button(page, "Scan source code")
            check(metric_value(page, "Total findings") == "0", "secure sample has findings")
            check(page.get_by_text("does not prove the code is secure").count() >= 1, "caveat missing")
        j.step(20, "Test secure source code", s20)

        def s21():
            textbox(page, "Source code").fill("")
            textbox(page, "Source code").blur()
            wait_idle(page)
            click_button(page, "Scan source code")
            check(page.get_by_text("No source code to scan").count() == 1, "empty input not rejected")
        j.step(21, "Test empty input", s21)

        def s22():
            uploader = page.locator('[data-testid="stFileUploader"] input[type="file"]')
            uploader.set_input_files(files=[{"name": "notes.exe", "mimeType": "application/octet-stream", "buffer": b"MZ synthetic"}])
            wait_idle(page, settle_ms=1200)
            check(page.get_by_text("Unsupported file type '.exe'").count() == 1, "unsupported file not rejected")
            big = b"# synthetic padding\n" * 60000
            uploader.set_input_files(files=[{"name": "large_input.py", "mimeType": "text/x-python", "buffer": big}])
            wait_idle(page, settle_ms=1500)
            check(page.get_by_text("Input is too large").count() == 1, "oversized file not rejected")
            return f"'.exe' rejected; {len(big):,}-byte file rejected"
        j.step(22, "Test unsupported file type and oversized input", s22)

        def s23():
            click_button(page, "Clear session")
            check(page.get_by_text("Session cleared").count() == 1, "no confirmation")
            check(page.get_by_text("No code scanned in this session.").count() == 1, "sidebar still shows a scan")
            check(textbox(page, "Source code").input_value() == "", "paste box not cleared")
        j.step(23, "Test clear-session functionality", s23)

        def s24():
            navigate(page, "About & Methodology")
            check(page.get_by_text("Detection rules").count() >= 1, "methodology missing")
            check(page.get_by_text("Security controls built into SecretShield").count() == 1, "controls missing")
        j.step(24, "Open the methodology page", s24)

        def s25():
            for label in ("Overview", "Findings", "Remediation & Verification", "Security Report", "Scan Source Code"):
                navigate(page, label)
            check(page.locator('[data-testid="stException"]').count() == 0, "exception rendered")
            check(not console, f"{len(console)} browser console/page errors")
            return "all pages reachable; 0 console errors"
        j.step(25, "Confirm the application remains functional throughout", s25)

        browser.close()

    passed = sum(r["status"] == "PASSED" for r in j.results)
    return {
        "executed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "url": url,
        "browser": "Chromium (Playwright)",
        "viewport": VIEWPORT,
        "total": len(j.results), "passed": passed, "failed": len(j.results) - passed,
        "console_errors": console,
        "steps": j.results,
    }


def write_results(results: dict) -> None:
    (OUT / "browser_test_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    lines = [
        "# Browser Test Results (actual execution)", "",
        f"- Executed: {results['executed_at']}",
        f"- Application URL: {results['url']}",
        f"- Browser: {results['browser']}, viewport {results['viewport']['width']}x{results['viewport']['height']}",
        f"- Steps: {results['total']} | Passed: {results['passed']} | Failed: {results['failed']}",
        f"- Browser console / page errors: {len(results['console_errors'])}", "",
        "| # | Step | Status | Detail | Seconds |", "|---|---|---|---|---|",
    ]
    for r in results["steps"]:
        detail = r["detail"].replace("|", "/")
        lines.append(f"| {r['step']} | {r['name']} | {r['status']} | {detail} | {r['seconds']} |")
    if results["console_errors"]:
        lines += ["", "## Console errors", ""] + [f"- `{c}`" for c in results["console_errors"]]
    (OUT / "browser_test_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", help="URL of an already running SecretShield app")
    args = parser.parse_args()
    if args.url:
        results = run(args.url)
    else:
        with StreamlitServer(EVIDENCE / "logs" / "streamlit_server_browser_test.log") as server:
            results = run(server.url)
    write_results(results)
    print(f"\nBrowser test: {results['passed']}/{results['total']} steps passed")
    return 0 if results["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
