"""Remediation guidance, fix previews and before/after verification."""

from conftest import SAMPLES, VULNERABLE_SECRETS

from remediation import apply_fixes, compare_scans, get_guidance, suggest_fix
from scanner import scan_text


def _first(code, filename="r.py"):
    return scan_text(code, filename).findings[0]


def test_guidance_is_complete_for_every_rule(vulnerable_code):
    findings = scan_text(vulnerable_code, "vulnerable_sample.py").findings
    assert {f.rule_id for f in findings} == {"SS001", "SS002", "SS003", "SS004", "SS005"}
    for f in findings:
        g = get_guidance(f)
        for key in ("what", "why", "consequences", "fix", "example", "guidance", "if_exposed"):
            assert g[key], f"{key} missing for {f.rule_id}"
        assert any("rotate" in item.lower() for item in g["if_exposed"])


def test_python_replacement_preview():
    code = 'DB_PASSWORD = "PreviewPass#2026"  # main database'
    suggestion = suggest_fix(code, _first(code))
    assert suggestion["supported"]
    assert suggestion["replacement"] == 'DB_PASSWORD = os.getenv("DB_PASSWORD")  # main database'
    assert "PreviewPass" not in suggestion["replacement"]


def test_javascript_replacement_preview():
    code = 'const apiKey = "js_preview_key_7a6b5c";'
    suggestion = suggest_fix(code, _first(code, "app.js"))
    assert suggestion["replacement"] == "const apiKey = process.env.API_KEY;"


def test_fallback_removal_preview():
    code = 'TOKEN = os.getenv("SESSION_TOKEN", "fallback_token_1q2w3e")'
    suggestion = suggest_fix(code, _first(code))
    assert suggestion["replacement"] == 'TOKEN = os.getenv("SESSION_TOKEN")'


def test_unsupported_pattern_returns_manual_guidance():
    code = 'connect(host="db", password="ManualOnlyPass#1")'
    suggestion = suggest_fix(code, _first(code))
    assert suggestion["supported"] is False
    assert suggestion["replacement"] is None
    assert suggestion["reason"]


def test_apply_fixes_on_vulnerable_sample(vulnerable_code):
    before = scan_text(vulnerable_code, "vulnerable_sample.py")
    result = apply_fixes(vulnerable_code, before.findings)
    assert "import os" in result["code"]
    assert len(result["applied"]) + len(result["manual"]) == len(before.findings)
    after = scan_text(result["code"], "vulnerable_sample.py")
    manual_ids = {fid for fid, _ in result["manual"]}
    manual_rules = sorted(f.rule_id for f in before.findings if f.finding_id in manual_ids)
    assert sorted(f.rule_id for f in after.findings) == manual_rules
    for secret in ("DemoOnlyPassword123", "demo_nonfunctional_api_key_123", "FakeMongoPass77"):
        assert secret not in result["code"]
    # The original sample file on disk is untouched.
    assert (SAMPLES / "vulnerable_sample.py").read_text(encoding="utf-8") == vulnerable_code


def test_compare_full_remediation(vulnerable_code):
    before = scan_text(vulnerable_code, "vulnerable_sample.py")
    after = scan_text((SAMPLES / "secure_sample.py").read_text(encoding="utf-8"), "vulnerable_sample.py")
    c = compare_scans(before, after)
    assert c["before_total"] == len(before.findings)
    assert c["after_total"] == 0
    assert c["resolved_count"] == len(before.findings)
    assert c["reduction_percent"] == 100.0
    assert c["after_risk_score"] == 0
    assert "does not prove" in c["status"]


def test_compare_detects_remaining_and_new_findings():
    before = scan_text('DB_PASSWORD = "BeforePass#2026"\nAPI_KEY = "before_key_1a2b3c4d"\n', "v.py")
    after = scan_text('DB_PASSWORD = "StillHardcoded#99"\nAPI_KEY = os.getenv("API_KEY")\nNEW_TOKEN = "Bearer new_token_aa11bb22"\n', "v.py")
    c = compare_scans(before, after)
    assert c["resolved_count"] == 1 and c["resolved"][0]["rule_id"] == "SS002"
    assert c["remaining_count"] == 1 and c["remaining"][0]["variable_name"] == "DB_PASSWORD"
    assert c["new_count"] == 1 and c["new"][0]["rule_id"] == "SS003"
    assert c["reduction_percent"] == round((2 - 2) / 2 * 100, 1)


def test_compare_with_no_original_findings_has_undefined_reduction():
    empty = scan_text("x = 1\n", "e.py")
    c = compare_scans(empty, empty)
    assert c["reduction_percent"] is None


def test_matching_is_line_independent():
    before = scan_text('API_KEY = "moved_key_9z8y7x6w"\n', "m.py")
    after = scan_text('\n\n\n# moved down\nAPI_KEY = "moved_key_9z8y7x6w"\n', "m.py")
    c = compare_scans(before, after)
    assert c["remaining_count"] == 1 and c["new_count"] == 0


def test_comparison_output_contains_no_secrets(vulnerable_code):
    before = scan_text(vulnerable_code, "vulnerable_sample.py")
    after = scan_text(apply_fixes(vulnerable_code, before.findings)["code"], "vulnerable_sample.py")
    text = str(compare_scans(before, after))
    for secret in VULNERABLE_SECRETS:
        assert secret not in text
