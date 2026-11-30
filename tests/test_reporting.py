"""Sanitized report structure and content."""

import json

from remediation import compare_scans
from reporting import build_report, report_to_html, report_to_json
from scanner import scan_text


def test_report_structure(vulnerable_code):
    scan = scan_text(vulnerable_code, "vulnerable_sample.py")
    report = build_report(scan)
    for key in ("report_title", "generated_at", "tool", "scan", "summary", "findings",
                "security_controls", "limitations", "disclaimer", "risk_score_formula"):
        assert key in report
    assert report["summary"]["total_findings"] == len(scan.findings) == len(report["findings"])
    first = report["findings"][0]
    for key in ("finding_id", "rule_id", "vulnerability_type", "filename", "line_number", "severity",
                "confidence", "masked_secret", "description", "security_risk", "remediation_hint",
                "cwe_reference", "recommended_fix"):
        assert key in first
    assert report["verification"] is None


def test_json_report_is_valid_and_round_trips(vulnerable_code):
    report = build_report(scan_text(vulnerable_code, "vulnerable_sample.py"))
    assert json.loads(report_to_json(report)) == report


def test_report_includes_verification_results(vulnerable_code):
    before = scan_text(vulnerable_code, "vulnerable_sample.py")
    after = scan_text("import os\nAPI_KEY = os.getenv('API_KEY')\n", "vulnerable_sample.py")
    report = build_report(before, compare_scans(before, after))
    assert report["verification"]["after_total"] == 0
    assert "Verification (before vs after)" in report_to_html(report)


def test_report_uses_base_filename_only():
    report = build_report(scan_text('API_KEY = "path_check_key_112233"', "C:/Users/someone/project/app.py"))
    assert report["scan"]["filename"] == "app.py"
    assert "Users" not in report_to_json(report)


def test_html_report_has_no_scripts_and_restrictive_csp(vulnerable_code):
    html = report_to_html(build_report(scan_text(vulnerable_code, "vulnerable_sample.py")))
    assert "<script" not in html.lower()
    assert "Content-Security-Policy" in html
    assert "not a CVSS" in html
