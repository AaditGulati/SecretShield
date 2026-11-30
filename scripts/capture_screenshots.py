"""Capture real screenshots of the running SecretShield app with Playwright.

    python scripts/capture_screenshots.py            # starts its own local server
    python scripts/capture_screenshots.py --url URL  # uses an already running app

Every screenshot shows an actual application state produced by real
interactions. Output: evidence/screenshots/SS_*.png and
evidence/screenshots/screenshots_manifest.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from browser_helpers import EVIDENCE, VIEWPORT, StreamlitServer, click_button, navigate, open_app, textbox, wait_idle  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

OUT = EVIDENCE / "screenshots"
REPORTS = EVIDENCE / "reports"

SHOTS = {
    "SS_01": ("SS_01_homepage.png", "SecretShield overview page: branding, Detect-Explain-Fix-Verify-Report workflow and the five supported rules.", "Overview", "5. Implementation"),
    "SS_02": ("SS_02_source_code_input.png", "Source-code scanner with paste box, file upload, format/size limits and synthetic demo loaders.", "Input", "5. Implementation"),
    "SS_03": ("SS_03_vulnerable_sample_loaded.png", "Synthetic vulnerable sample (fake credentials only) loaded into the scanner.", "Input", "6. Testing and Results"),
    "SS_04": ("SS_04_vulnerable_scan_results.png", "Actual scan result for vulnerable_sample.py: finding counts by severity and heuristic risk score.", "Detection", "6. Testing and Results"),
    "SS_05": ("SS_05_findings_dashboard.png", "Findings dashboard: metrics, severity distribution, risk indicator and findings table.", "Findings dashboard", "6. Testing and Results"),
    "SS_06": ("SS_06_password_detection.png", "Expanded SS001 hardcoded-password finding with masked value, risk explanation and fix.", "SS001", "6. Testing and Results"),
    "SS_07": ("SS_07_api_key_detection.png", "Expanded SS002 hardcoded API key finding.", "SS002", "6. Testing and Results"),
    "SS_08": ("SS_08_token_detection.png", "Expanded SS003 authentication token finding (MEDIUM default severity).", "SS003", "6. Testing and Results"),
    "SS_09": ("SS_09_private_key_detection.png", "Expanded SS004 private-key finding; key material is redacted.", "SS004", "6. Testing and Results"),
    "SS_10": ("SS_10_database_url_detection.png", "Expanded SS005 database connection-string finding; user, password and host are masked.", "SS005", "6. Testing and Results"),
    "SS_11": ("SS_11_severity_filter.png", "Findings filtered to HIGH severity only.", "Filtering", "6. Testing and Results"),
    "SS_12": ("SS_12_masked_credentials.png", "Findings table showing only masked values (fixed-length ******** mask).", "Masking", "7. Security Analysis"),
    "SS_13": ("SS_13_remediation_guidance.png", "Remediation guidance: what, why, consequences, secure example, line-specific replacement and rotation advice.", "Remediation", "5. Implementation"),
    "SS_14": ("SS_14_corrected_code_workspace.png", "Corrected-code workspace after applying automatic replacements; original shown masked on the left.", "Remediation", "5. Implementation"),
    "SS_15": ("SS_15_verification_results.png", "Verification rescan after automatic replacements only: resolved and remaining findings.", "Verification", "6. Testing and Results"),
    "SS_16": ("SS_16_before_after_comparison.png", "Before-and-after comparison after loading the secure reference version (secure_sample.py).", "Verification", "6. Testing and Results"),
    "SS_17": ("SS_17_secure_code_scan.png", "Actual scan of secure_sample.py: zero findings for the supported rules, with the not-a-proof caveat.", "Detection", "6. Testing and Results"),
    "SS_18": ("SS_18_mixed_sample_scan.png", "Actual findings for mixed_sample.py (real fake credentials among secure references and placeholders).", "Detection", "6. Testing and Results"),
    "SS_19": ("SS_19_false_positive_test.png", "Actual result for false_positive_sample.py: one LOW-severity marker-only finding (a genuine false positive).", "False-positive filtering", "6. Testing and Results"),
    "SS_20": ("SS_20_empty_input_validation.png", "Validation message for an empty scan request.", "Input validation", "7. Security Analysis"),
    "SS_21": ("SS_21_unsupported_file_validation.png", "Server-side rejection of an unsupported file type (.exe).", "Input validation", "7. Security Analysis"),
    "SS_22": ("SS_22_oversized_input_validation.png", "Rejection of a 1,200,000-byte upload that exceeds the 1 MB limit.", "Input validation", "7. Security Analysis"),
    "SS_23": ("SS_23_security_report.png", "Sanitized security report view including verification results, controls and limitations.", "Reporting", "6. Testing and Results"),
    "SS_24": ("SS_24_report_download.png", "Report download area with sanitized JSON preview after a successful download.", "Reporting", "6. Testing and Results"),
    "SS_25": ("SS_25_detection_methodology.png", "Detection rules and methodology explained in the application.", "Methodology", "4. Design and Methodology"),
    "SS_26": ("SS_26_security_controls.png", "Security controls built into SecretShield and ethical boundaries.", "Security controls", "7. Security Analysis"),
    "SS_27": ("SS_27_product_comparison.png", "Existing-tool comparison: measured results on the synthetic dataset and documented feature differences.", "Comparison", "3. Background"),
    "SS_28": ("SS_28_final_application_overview.png", "Final overview after a full Detect-Explain-Fix-Verify run (session summary populated).", "Overview", "6. Testing and Results"),
}


class Capturer:
    def __init__(self, page):
        self.page = page
        self.manifest: list[dict] = []

    def shot(self, shot_id: str, selector: str | None = None, height: int = 1000) -> None:
        filename, caption, feature, section = SHOTS[shot_id]
        path = OUT / filename
        if selector:
            target = self.page.locator(selector).first
            box = target.bounding_box()
            needed = int(box["height"]) + 160 if box else height
            self.page.set_viewport_size({"width": VIEWPORT["width"], "height": max(height, min(needed, 4000))})
            wait_idle(self.page, settle_ms=500)
            target.scroll_into_view_if_needed()
            self.page.wait_for_timeout(400)
            target.screenshot(path=str(path))
        else:
            self.page.set_viewport_size({"width": VIEWPORT["width"], "height": height})
            scroll_to_top(self.page)
            wait_idle(self.page, settle_ms=500)
            self.page.screenshot(path=str(path))
        self.page.set_viewport_size(VIEWPORT)
        data = path.read_bytes()
        self.manifest.append({
            "id": shot_id, "file": f"evidence/screenshots/{filename}", "caption": caption, "feature": feature,
            "report_section": section, "captured_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "bytes": len(data), "width": int.from_bytes(data[16:20], "big"), "height": int.from_bytes(data[20:24], "big"),
            "sha256": hashlib.sha256(data).hexdigest(), "type": "Live application browser screenshot (Playwright, Chromium)",
        })
        print(f"captured {filename} ({len(data):,} bytes)")


def scroll_to_top(page) -> None:
    page.evaluate("""() => {
        window.scrollTo(0, 0);
        for (const el of document.querySelectorAll('[data-testid="stMain"], [data-testid="stAppViewContainer"], section')) {
            if (el.scrollTop > 0) el.scrollTop = 0;
        }
    }""")


def set_expanded(page, prefix: str, expanded: bool) -> None:
    expander = page.locator('[data-testid="stExpander"]').filter(has_text=prefix).first
    is_open = expander.locator("details").first.get_attribute("open") is not None
    if is_open != expanded:
        expander.locator("summary").first.click()
        wait_idle(page)


def scan_sample(page, button: str) -> None:
    navigate(page, "Scan Source Code")
    click_button(page, button)
    click_button(page, "Scan source code")
    page.locator(".st-key-scan_result").wait_for(timeout=15000)


def run(url: str) -> list[dict]:
    OUT.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport=VIEWPORT, accept_downloads=True, device_scale_factor=1)
        page = context.new_page()
        c = Capturer(page)

        open_app(page, url)
        c.shot("SS_01", height=1080)
        navigate(page, "Scan Source Code")
        c.shot("SS_02")
        click_button(page, "Load vulnerable demo sample")
        c.shot("SS_03")
        click_button(page, "Scan source code")
        page.locator(".st-key-scan_result").wait_for(timeout=15000)
        c.shot("SS_04", height=1450)

        click_button(page, "Open findings dashboard")
        c.shot("SS_05", height=1500)
        for shot_id, prefix in (("SS_06", "F001 ·"), ("SS_07", "F003 ·"), ("SS_08", "F005 ·"), ("SS_09", "F009 ·"), ("SS_10", "F008 ·")):
            set_expanded(page, prefix, True)
            c.shot(shot_id, selector=f'[data-testid="stExpander"]:has-text("{prefix}")', height=1200)
            set_expanded(page, prefix, False)
        page.locator('[data-testid="stButtonGroup"]').get_by_text("HIGH", exact=True).click()
        wait_idle(page)
        c.shot("SS_11", height=1350)
        page.locator('[data-testid="stButtonGroup"]').get_by_text("All", exact=True).click()
        wait_idle(page)
        c.shot("SS_12", selector=".st-key-findings_table", height=1200)

        navigate(page, "Remediation & Verification")
        c.shot("SS_13", height=1500)
        click_button(page, "Apply suggested secure replacements")
        c.shot("SS_14", selector=".st-key-workspace", height=1200)
        click_button(page, "Run verification rescan")
        page.locator(".st-key-verification").wait_for(timeout=15000)
        c.shot("SS_15", selector=".st-key-verification", height=1000)
        click_button(page, "Load secure reference version")
        click_button(page, "Run verification rescan")
        c.shot("SS_16", selector=".st-key-comparison", height=1400)

        navigate(page, "Security Report")
        c.shot("SS_23", selector=".st-key-report_view", height=1400)
        for label in ("Download sanitized JSON report", "Download sanitized HTML report"):
            with page.expect_download(timeout=20000) as info:
                page.get_by_role("button", name=label).click()
            info.value.save_as(REPORTS / info.value.suggested_filename)
        set_expanded(page, "Preview sanitized JSON", True)
        c.shot("SS_24", selector=".st-key-report_downloads", height=1200)

        scan_sample(page, "Load secure demo sample")
        c.shot("SS_17", height=1400)
        scan_sample(page, "Load mixed sample")
        click_button(page, "Open findings dashboard")
        c.shot("SS_18", height=1400)
        scan_sample(page, "Load false-positive sample")
        click_button(page, "Open findings dashboard")
        c.shot("SS_19", height=1250)

        navigate(page, "Scan Source Code")
        textbox(page, "Source code").fill("")
        textbox(page, "Source code").blur()
        wait_idle(page)
        click_button(page, "Scan source code")
        page.get_by_text("No source code to scan").wait_for(timeout=10000)
        c.shot("SS_20")
        uploader = page.locator('[data-testid="stFileUploader"] input[type="file"]')
        uploader.set_input_files(files=[{"name": "notes.exe", "mimeType": "application/octet-stream", "buffer": b"MZ synthetic"}])
        wait_idle(page, settle_ms=1200)
        page.get_by_text("Unsupported file type").wait_for(timeout=10000)
        c.shot("SS_21")
        uploader.set_input_files(files=[{"name": "large_input.py", "mimeType": "text/x-python",
                                         "buffer": b"# synthetic padding\n" * 60000}])
        wait_idle(page, settle_ms=1500)
        page.get_by_text("Input is too large").wait_for(timeout=10000)
        c.shot("SS_22")

        navigate(page, "About & Methodology")
        c.shot("SS_25", selector=".st-key-about_methodology", height=1300)
        c.shot("SS_26", selector=".st-key-about_controls", height=1100)
        c.shot("SS_27", selector=".st-key-about_comparison", height=1200)

        navigate(page, "Overview")
        click_button(page, "Run synthetic vulnerable demo")
        navigate(page, "Remediation & Verification")
        click_button(page, "Load secure reference version")
        click_button(page, "Run verification rescan")
        navigate(page, "Overview")
        c.shot("SS_28", height=1080)
        browser.close()
    return c.manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", help="URL of an already running SecretShield app")
    args = parser.parse_args()
    if args.url:
        manifest = run(args.url)
    else:
        with StreamlitServer(EVIDENCE / "logs" / "streamlit_server_screenshots.log") as server:
            manifest = run(server.url)
    (OUT / "screenshots_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"{len(manifest)} screenshots captured")
    return 0 if len(manifest) == len(SHOTS) else 1


if __name__ == "__main__":
    sys.exit(main())
