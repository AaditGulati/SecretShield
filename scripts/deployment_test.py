"""Browser test and screenshot capture for the public demo deployment.

    python scripts/deployment_test.py --local       # pre-deployment check: local server with SECRETSHIELD_PUBLIC_DEMO=1
    python scripts/deployment_test.py --url URL     # the deployed app, e.g. https://<name>.streamlit.app

Runs the public-demo journey in Chromium (Playwright), checks that no code
input exists, compares every number shown with the local engine's own result
and captures screenshots of the states actually reached.

Results: evidence/deployment/<local_precheck|live>/deployment_test_results.{json,md}
         evidence/deployment/<local_precheck|live>/screenshots/DEP_*.png
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import traceback
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from browser_helpers import EVIDENCE, ROOT, VIEWPORT, StreamlitServer, main_text, metric_value, wait_idle  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from remediation import apply_fixes, compare_scans  # noqa: E402
from scanner import generate_summary, scan_file, scan_text  # noqa: E402
from utils import read_text_file  # noqa: E402

sys.path.insert(0, str(ROOT / "tests"))
from conftest import VULNERABLE_SECRETS  # noqa: E402

SAMPLES = ROOT / "samples"
WAKE_BUTTON = re.compile(r"get this app back up", re.I)

SHOTS = {
    "DEP_01": ("DEP_01_public_overview.png", "Public URL opened in Chromium: overview page with the Public demo mode sidebar notice."),
    "DEP_02": ("DEP_02_cloud_privacy_notice.png", "Privacy statement shown in public demo mode (cloud-server processing, no visitor input)."),
    "DEP_03": ("DEP_03_scan_page_no_code_inputs.png", "Scanner in public demo mode: no paste box, no filename field and no file upload."),
    "DEP_04": ("DEP_04_sample_masked_preview.png", "Synthetic vulnerable sample selected; read-only preview with detected values masked."),
    "DEP_05": ("DEP_05_scan_result.png", "Scan result for vulnerable_sample.py produced by the server."),
    "DEP_06": ("DEP_06_findings_table.png", "Findings table with masked values only."),
    "DEP_07": ("DEP_07_readonly_workspace.png", "Read-only corrected-code view after applying the suggested replacements."),
    "DEP_08": ("DEP_08_verification_partial.png", "Verification rescan after automatic replacements: resolved and remaining findings."),
    "DEP_09": ("DEP_09_verification_secure_reference.png", "Verification rescan of the secure reference version: zero findings."),
    "DEP_10": ("DEP_10_security_report.png", "Sanitized security report showing Public demo mode and processing location."),
    "DEP_11": ("DEP_11_mixed_sample_result.png", "Scan result for mixed_sample.py in public demo mode."),
    "DEP_12": ("DEP_12_about_processing_location.png", "About page: security controls and local vs hosted processing statements."),
}


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def http_probe(url: str) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": "SecretShield-deployment-test"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            body = response.read(200).decode("utf-8", "replace")
            return {"url": url, "status": response.status, "final_url": response.geturl(), "body_start": body[:80]}
    except urllib.error.HTTPError as exc:
        return {"url": url, "status": exc.code, "error": str(exc.reason)}
    except OSError as exc:
        return {"url": url, "status": None, "error": f"{type(exc).__name__}: {exc}"}


def find_app(page, timeout_s: float = 300) -> tuple[object, str]:
    """Return the Page or Frame that contains the Streamlit app, waking a sleeping app if needed."""
    deadline = time.monotonic() + timeout_s
    woke = False
    while time.monotonic() < deadline:
        for frame in [page.main_frame] + [f for f in page.frames if f is not page.main_frame]:
            try:
                if frame.locator('[data-testid="stSidebar"]').count() and frame.get_by_text("SecretShield", exact=True).count():
                    where = "top-level page" if frame is page.main_frame else f"iframe {frame.url}"
                    return (page if frame is page.main_frame else frame), where + (" (after waking the app)" if woke else "")
            except Exception:
                pass
        wake = page.get_by_role("button", name=WAKE_BUTTON)
        if wake.count():
            wake.first.click()
            woke = True
        page.wait_for_timeout(2000)
    raise TimeoutError(f"SecretShield UI not found within {timeout_s:.0f}s")


def navigate(app, label: str) -> None:
    app.locator('[data-testid="stSidebar"]').get_by_text(label, exact=True).click()
    wait_idle(app, timeout_ms=60000)
    app.locator(".ss-page-title, .ss-hero").first.wait_for(timeout=60000)


def click(app, name: str) -> None:
    app.get_by_role("button", name=name).first.click()
    wait_idle(app, timeout_ms=60000)


def scroll_to_top(app) -> None:
    app.evaluate("""() => {
        window.scrollTo(0, 0);
        for (const el of document.querySelectorAll('[data-testid="stMain"], [data-testid="stAppViewContainer"], section')) {
            if (el.scrollTop > 0) el.scrollTop = 0;
        }
    }""")


class Recorder:
    def __init__(self, page, app, out: Path):
        self.page, self.app, self.out = page, app, out
        self.steps: list[dict] = []
        self.shots: list[dict] = []

    def step(self, number: int, name: str, func) -> None:
        start = time.perf_counter()
        try:
            detail = func() or ""
            status = "PASSED"
        except Exception as exc:  # record and continue with the next step
            status, detail = "FAILED", f"{type(exc).__name__}: {exc}"
            traceback.print_exc()
        self.steps.append({"step": number, "name": name, "status": status, "detail": detail,
                           "seconds": round(time.perf_counter() - start, 2)})
        print(f"[{status}] {number:02d} {name} {('- ' + detail) if detail else ''}", flush=True)

    def shot(self, shot_id: str, selector: str | None = None) -> None:
        filename, caption = SHOTS[shot_id]
        path = self.out / "screenshots" / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if selector:
                target = self.app.locator(selector).first
                box = target.bounding_box()
                needed = int(box["height"]) + 220 if box else VIEWPORT["height"]
                self.page.set_viewport_size({"width": VIEWPORT["width"], "height": max(VIEWPORT["height"], min(needed, 4000))})
                wait_idle(self.app, settle_ms=600, timeout_ms=60000)
                target.scroll_into_view_if_needed()
                self.page.wait_for_timeout(500)
                target.screenshot(path=str(path))
            else:
                scroll_to_top(self.app)
                wait_idle(self.app, settle_ms=600, timeout_ms=60000)
                self.page.screenshot(path=str(path))
        finally:
            self.page.set_viewport_size(VIEWPORT)
        data = path.read_bytes()
        self.shots.append({
            "id": shot_id, "file": path.relative_to(ROOT).as_posix(), "caption": caption,
            "captured_at": datetime.now().astimezone().isoformat(timespec="seconds"), "bytes": len(data),
            "width": int.from_bytes(data[16:20], "big"), "height": int.from_bytes(data[20:24], "big"),
            "sha256": hashlib.sha256(data).hexdigest(),
            "type": "Browser screenshot of the running application (Playwright, Chromium)",
        })
        print(f"captured {filename} ({len(data):,} bytes)", flush=True)


def expected_values() -> dict:
    vulnerable = scan_file(SAMPLES / "vulnerable_sample.py")
    code = read_text_file(SAMPLES / "vulnerable_sample.py")
    fixed = scan_text(apply_fixes(code, vulnerable.findings)["code"], "vulnerable_sample.py")
    return {
        "vulnerable": vulnerable,
        "summary": generate_summary(vulnerable.findings),
        "partial": compare_scans(vulnerable, fixed),
        "counts": {name: len(scan_file(SAMPLES / name).findings)
                   for name in ("secure_sample.py", "mixed_sample.py", "false_positive_sample.py")},
    }


def run(url: str, out: Path, target: str) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    downloads = out / "downloads"
    downloads.mkdir(exist_ok=True)
    want = expected_values()
    vulnerable, summary, partial = want["vulnerable"], want["summary"], want["partial"]
    probes = [http_probe(url)]
    if target == "live":
        probes.append(http_probe(url.rstrip("/") + "/~/+/_stcore/health"))
    seen_text: list[str] = []
    console: list[dict] = []

    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport=VIEWPORT, accept_downloads=True)
        page = context.new_page()
        page.on("console", lambda m: console.append({"type": "console", "text": m.text, "url": m.location.get("url", "")})
                if m.type == "error" else None)
        page.on("pageerror", lambda exc: console.append({"type": "pageerror", "text": str(exc), "url": page.url}))
        started = time.perf_counter()
        page.goto(url, wait_until="domcontentloaded", timeout=180000)
        app, where = find_app(page)
        app.get_by_text("SecretShield", exact=True).first.wait_for(timeout=60000)
        wait_idle(app, settle_ms=1500, timeout_ms=120000)
        load_seconds = round(time.perf_counter() - started, 1)
        r = Recorder(page, app, out)

        def text() -> str:
            value = main_text(app)
            seen_text.append(value)
            return value

        def s1():
            check(app.get_by_text("Run synthetic vulnerable demo").count() > 0, "overview not rendered")
            r.shot("DEP_01")
            return f"app found in {where}; UI ready after {load_seconds}s; page URL {page.url}"
        r.step(1, "Open the public URL", s1)

        def s2():
            sidebar = app.locator('[data-testid="stSidebar"]').inner_text()
            check("Public demo mode" in sidebar, "sidebar does not show Public demo mode")
            check("Local mode" not in sidebar, "sidebar claims Local mode")
            return "sidebar shows 'Public demo mode'"
        r.step(2, "Public demo mode is active", s2)

        def s3():
            body = text()
            check("Streamlit Community Cloud server" in body, "cloud processing statement missing")
            check("accepts no code from visitors" in body, "no-input statement missing")
            check("Runs on 127.0.0.1 only" not in body, "local-only claim shown on the hosted copy")
            r.shot("DEP_02", ".ss-card:has-text('Public demo mode:')")
            return "privacy card describes cloud-server processing and no visitor input"
        r.step(3, "Privacy statement distinguishes cloud processing", s3)

        def s4():
            navigate(app, "Scan Source Code")
            counts = {
                "textarea": app.locator("textarea").count(),
                "file input": app.locator('input[type="file"]').count(),
                "file uploader widget": app.locator('[data-testid="stFileUploader"]').count(),
                "main-area text box": app.locator('[data-testid="stMain"]').get_by_role("textbox").count(),
            }
            check(all(v == 0 for v in counts.values()), f"code inputs present: {counts}")
            check(app.get_by_text("Pasting and uploading code are disabled").count() >= 1, "disabled-input notice missing")
            r.shot("DEP_03")
            return "0 textareas, 0 file inputs, 0 uploader widgets, 0 main-area text boxes"
        r.step(4, "No paste box or file upload exists", s4)

        def s5():
            click(app, "Load vulnerable demo sample")
            app.get_by_text("Selected sample: vulnerable_sample.py").wait_for(timeout=60000)
            # The caption can render before the code block; wait for the masked preview itself.
            app.locator('[data-testid="stCode"]').filter(has_text="********").first.wait_for(timeout=60000)
            body = text()
            check("********" in body, "preview not masked")
            leaked = [s for s in VULNERABLE_SECRETS if s in body]
            check(not leaked, f"{len(leaked)} raw synthetic values visible in preview")
            r.shot("DEP_04")
            return f"preview masked; 0 of {len(VULNERABLE_SECRETS)} known synthetic values visible"
        r.step(5, "Load the synthetic vulnerable sample", s5)

        def s6():
            click(app, "Scan source code")
            app.locator(".st-key-scan_result").wait_for(timeout=60000)
            got = {k: metric_value(app, k) for k in ("Total findings", "High severity", "Medium severity", "Low severity")}
            expect = {"Total findings": str(summary["total_findings"]), "High severity": str(summary["by_severity"]["HIGH"]),
                      "Medium severity": str(summary["by_severity"]["MEDIUM"]), "Low severity": str(summary["by_severity"]["LOW"])}
            check(got == expect, f"UI {got} != engine {expect}")
            check(metric_value(app, "Heuristic risk score") == f"{summary['risk_score']}/100", "risk score mismatch")
            r.shot("DEP_05", ".st-key-scan_result")
            return f"UI matches engine: {got}, risk {summary['risk_score']}/100"
        r.step(6, "Scan and compare counts with the engine", s6)

        def s7():
            click(app, "Open findings dashboard")
            rows = app.locator(".st-key-findings_table table tr").count() - 1
            check(rows == len(vulnerable.findings), f"table shows {rows} rows")
            body = text()
            leaked = [s for s in VULNERABLE_SECRETS if s in body]
            check(not leaked, f"{len(leaked)} raw values visible")
            r.shot("DEP_06", ".st-key-findings_table")
            return f"{rows} findings rendered, values masked"
        r.step(7, "Findings table is masked", s7)

        def s8():
            navigate(app, "Remediation & Verification")
            check(app.locator("textarea").count() == 0, "free-text workspace present")
            click(app, "Apply suggested secure replacements")
            view = app.locator(".st-key-workspace [data-testid='stCode']").nth(1).inner_text()
            check('os.getenv("DB_PASSWORD")' in view, "replacements not shown")
            leaked = [s for s in VULNERABLE_SECRETS if s in view]
            check(not leaked, f"{len(leaked)} raw values in corrected view")
            r.shot("DEP_07", ".st-key-workspace")
            return "no textarea; replacements applied in read-only masked view"
        r.step(8, "Read-only workspace and suggested replacements", s8)

        def s9():
            click(app, "Run verification rescan")
            app.locator(".st-key-verification").wait_for(timeout=60000)
            got = (metric_value(app, "Findings before"), metric_value(app, "Findings after"), metric_value(app, "Resolved"))
            expect = (str(partial["before_total"]), str(partial["after_total"]), str(partial["resolved_count"]))
            check(got == expect, f"UI {got} != engine {expect}")
            r.shot("DEP_08", ".st-key-verification")
            return f"before/after/resolved = {'/'.join(got)} (engine {'/'.join(expect)})"
        r.step(9, "Verification rescan after automatic replacements", s9)

        def s10():
            click(app, "Load secure reference version")
            click(app, "Run verification rescan")
            check(metric_value(app, "Findings after") == "0", "secure reference still has findings")
            r.shot("DEP_09", ".st-key-verification")
            return "0 findings after loading the secure reference"
        r.step(10, "Verification rescan of the secure reference", s10)

        state: dict = {}

        def s11():
            navigate(app, "Security Report")
            body = text()
            check("Public demo mode" in body, "report does not state the mode")
            for ext, label in (("json", "Download sanitized JSON report"), ("html", "Download sanitized HTML report")):
                with page.expect_download(timeout=60000) as info:
                    app.get_by_role("button", name=label).click()
                path = downloads / info.value.suggested_filename
                info.value.save_as(path)
                state[ext] = path
            data = json.loads(state["json"].read_text(encoding="utf-8"))
            check(data["summary"]["total_findings"] == len(vulnerable.findings), "report total mismatch")
            check(data["verification"]["after_total"] == 0, "verification missing from report")
            texts = state["json"].read_text(encoding="utf-8") + state["html"].read_text(encoding="utf-8")
            leaked = [s for s in VULNERABLE_SECRETS if s in texts]
            check(not leaked, f"{len(leaked)} raw values in downloaded reports")
            r.shot("DEP_10", ".st-key-report_view")
            return (f"downloaded {state['json'].name} and {state['html'].name}; {len(data['findings'])} findings; "
                    f"verification after={data['verification']['after_total']}; 0 raw values")
        r.step(11, "Download and validate the sanitized reports", s11)

        def sample_step(button: str, name: str, shot: str | None = None):
            def inner():
                navigate(app, "Scan Source Code")
                click(app, button)
                click(app, "Scan source code")
                app.locator(".st-key-scan_result").wait_for(timeout=60000)
                got = metric_value(app, "Total findings")
                check(got == str(want["counts"][name]), f"UI {got} != engine {want['counts'][name]}")
                if shot:
                    r.shot(shot, ".st-key-scan_result")
                return f"{name}: {got} findings (engine {want['counts'][name]})"
            return inner
        r.step(12, "Secure sample", sample_step("Load secure demo sample", "secure_sample.py"))
        r.step(13, "Mixed sample", sample_step("Load mixed sample", "mixed_sample.py", "DEP_11"))
        r.step(14, "False-positive sample", sample_step("Load false-positive sample", "false_positive_sample.py"))

        def s15():
            navigate(app, "About & Methodology")
            check(app.get_by_text("Public demo mode (this session).").count() == 1, "processing location missing")
            r.shot("DEP_12", ".st-key-about_controls")
            return "About page states Public demo mode and both processing locations"
        r.step(15, "About page processing location", s15)

        def s16():
            navigate(app, "Scan Source Code")
            click(app, "Clear session")
            check(app.get_by_text("Session cleared").count() == 1, "no confirmation")
            check(app.get_by_text("No code scanned in this session.").count() == 1, "sidebar still shows a scan")
        r.step(16, "Clear session", s16)

        def s17():
            for label in ("Overview", "Findings", "Remediation & Verification", "Security Report", "About & Methodology"):
                navigate(app, label)
                text()
            check(app.locator('[data-testid="stException"]').count() == 0, "exception rendered")
            joined = " ".join(seen_text)
            leaked = [s for s in VULNERABLE_SECRETS if s in joined]
            check(not leaked, f"{len(leaked)} raw values seen across pages")
            app_errors = [c for c in console if target == "local" or "/~/+/" in c["url"] or c["type"] == "pageerror"]
            check(not app_errors, f"{len(app_errors)} console/page errors from the app")
            return (f"all pages reachable; 0 exceptions; 0 raw values across {len(seen_text)} page captures; "
                    f"{len(console)} console errors in total ({len(console) - len(app_errors)} from the hosting wrapper)")
        r.step(17, "Application remains functional; no leaks or errors", s17)

        browser_version = browser.version
        browser.close()

    passed = sum(s["status"] == "PASSED" for s in r.steps)
    return {
        "target": target, "url": url, "app_location": where,
        "executed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "executed_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "browser": f"Chromium {browser_version} (Playwright)", "viewport": VIEWPORT,
        "http_probes": probes, "ui_ready_seconds": load_seconds,
        "total": len(r.steps), "passed": passed, "failed": len(r.steps) - passed,
        "console_errors": console, "steps": r.steps, "screenshots": r.shots,
    }


def write_results(results: dict, out: Path) -> None:
    (out / "deployment_test_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out / "screenshots" / "deployment_screenshots_manifest.json").write_text(
        json.dumps(results["screenshots"], indent=2), encoding="utf-8")
    title = "Live Deployment Test" if results["target"] == "live" else "Pre-deployment Public-Mode Test (local server)"
    lines = [
        f"# {title} - actual execution", "",
        f"- Executed: {results['executed_at']} ({results['executed_at_utc']} UTC)",
        f"- Application URL: {results['url']}",
        f"- App located in: {results['app_location']}",
        f"- Browser: {results['browser']}, viewport {results['viewport']['width']}x{results['viewport']['height']}",
        f"- UI ready after: {results['ui_ready_seconds']} s",
        f"- Steps: {results['total']} | Passed: {results['passed']} | Failed: {results['failed']}",
        f"- Browser console / page errors recorded: {len(results['console_errors'])}", "",
        "## HTTP probes", "",
    ]
    lines += [f"- `{p['url']}` -> status {p['status']}" + (f" ({p.get('error')})" if p.get("error") else "")
              for p in results["http_probes"]]
    lines += ["", "## Steps", "", "| # | Step | Status | Detail | Seconds |", "|---|---|---|---|---|"]
    for s in results["steps"]:
        lines.append(f"| {s['step']} | {s['name']} | {s['status']} | {s['detail'].replace('|', '/')} | {s['seconds']} |")
    lines += ["", "## Screenshots", "", "| ID | File | Caption |", "|---|---|---|"]
    lines += [f"| {s['id']} | `{s['file']}` | {s['caption']} |" for s in results["screenshots"]]
    if results["console_errors"]:
        lines += ["", "## Console errors (verbatim)", ""]
        lines += [f"- {c['type']} at `{c['url'][:120]}`: `{c['text'][:300]}`" for c in results["console_errors"]]
    (out / "deployment_test_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", help="URL of the deployed app (https://<name>.streamlit.app)")
    group.add_argument("--local", action="store_true", help="start a local server in public demo mode")
    args = parser.parse_args()
    if args.local:
        out = EVIDENCE / "deployment" / "local_precheck"
        with StreamlitServer(out / "streamlit_server_public_mode.log", env={"SECRETSHIELD_PUBLIC_DEMO": "1"}) as server:
            results = run(server.url, out, "local")
    else:
        out = EVIDENCE / "deployment" / "live"
        results = run(args.url, out, "live")
    write_results(results, out)
    print(f"\nDeployment test ({results['target']}): {results['passed']}/{results['total']} steps passed")
    return 0 if results["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
