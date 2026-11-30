"""Scanner behaviour: line numbers, formats, filtering, dedup, scoring."""

from conftest import SAMPLES

from scanner import calculate_risk_score, generate_summary, mask_source, scan_file, scan_text


def test_vulnerable_sample_line_numbers_match_ground_truth(ground_truth):
    expected = {(e["line"], e["rule_id"]) for e in ground_truth["samples"]["vulnerable_sample.py"]["expected"]}
    found = {(f.line_number, f.rule_id) for f in scan_file(SAMPLES / "vulnerable_sample.py").findings}
    assert found == expected


def test_multiple_findings_on_separate_lines_keep_order():
    code = 'A = 1\nDB_PASSWORD = "FirstPass#2026"\n\nAPI_KEY = "second_key_9a8b7c6d"\n'
    findings = scan_text(code, "m.py").findings
    assert [(f.finding_id, f.line_number) for f in findings] == [("F001", 2), ("F002", 4)]


def test_output_is_deterministic():
    first = scan_file(SAMPLES / "mixed_sample.py")
    second = scan_file(SAMPLES / "mixed_sample.py")
    assert [f.to_dict() for f in first.findings] == [f.to_dict() for f in second.findings]


def test_supported_config_formats():
    json_rules = {f.rule_id for f in scan_file(SAMPLES / "vulnerable_config.json").findings}
    env_rules = {f.rule_id for f in scan_file(SAMPLES / "vulnerable_config.env").findings}
    assert json_rules == {"SS001", "SS002", "SS003", "SS004", "SS005"}
    assert env_rules == {"SS001", "SS002", "SS003", "SS005"}
    yaml = scan_text("database:\n  password: YamlDemoPass2026\n", "config.yaml").findings
    assert [(f.rule_id, f.line_number) for f in yaml] == [("SS001", 2)]
    js = scan_text('const apiKey = "js_demo_key_5f4e3d2c";\n', "app.js").findings
    assert [f.rule_id for f in js] == ["SS002"]


def test_overlapping_rules_produce_one_finding():
    code = 'DB_PASSWORD = "postgresql://u:OverlapPass12@db.demo.invalid/x"\nAUTH_TOKEN = "Bearer overlap_token_1234567"\n'
    findings = scan_text(code, "dup.py").findings
    assert [(f.line_number, f.rule_id) for f in findings] == [(1, "SS005"), (2, "SS003")]


def test_environment_references_are_not_flagged():
    code = (
        'import os\nAPI_KEY = os.getenv("API_KEY")\nPASSWORD = os.environ["DB_PASSWORD"]\n'
        'TOKEN = os.environ.get("TOKEN")\n'
    )
    assert scan_text(code, "env.py").findings == []
    assert scan_text("const apiKey = process.env.API_KEY;\n", "env.js").findings == []


def test_placeholders_and_empty_values_are_not_flagged():
    code = 'API_KEY = ""\nPASSWORD = None\nAPI_KEY = "<YOUR_API_KEY>"\nAUTH_TOKEN = "${AUTH_TOKEN}"\nSECRET_KEY = "****"\n'
    assert scan_text(code, "p.py").findings == []


def test_runtime_built_strings_are_not_flagged():
    code = 'password = f"{prefix}{suffix}"\nheaders = {"Authorization": f"Bearer {token}"}\n'
    assert scan_text(code, "f.py").findings == []


def test_benign_comment_is_not_flagged_but_commented_credential_is():
    code = '# Set DB_PASSWORD in your environment before running.\n# DB_PASSWORD = "OldCommitted#Pass1"\n'
    findings = scan_text(code, "c.py").findings
    assert [f.line_number for f in findings] == [2]
    assert findings[0].confidence == "MEDIUM"  # HIGH downgraded because it is in a comment


def test_weak_default_password_is_reported_with_low_confidence():
    finding = scan_text('ADMIN_PASSWORD = "changeme"', "w.py").findings[0]
    assert finding.confidence == "LOW"
    assert finding.severity == "HIGH"


def test_hardcoded_fallback_in_getenv_is_detected():
    findings = scan_text('TOKEN = os.getenv("SESSION_TOKEN", "fallback_token_9x8y7z")', "g.py").findings
    assert [f.rule_id for f in findings] == ["SS003"]


def test_empty_source_returns_no_findings_with_warning():
    result = scan_text("   \n\n", "empty.py")
    assert result.findings == []
    assert result.warnings


def test_secure_sample_has_no_findings():
    assert scan_file(SAMPLES / "secure_sample.py").findings == []


def test_summary_and_risk_score():
    findings = scan_file(SAMPLES / "vulnerable_sample.py").findings
    summary = generate_summary(findings)
    assert summary["total_findings"] == len(findings)
    assert sum(summary["by_severity"].values()) == len(findings)
    assert summary["rules_triggered_count"] == 5
    assert 0 <= summary["risk_score"] <= 100


def test_risk_score_boundaries():
    assert calculate_risk_score([]) == 0
    one_medium = scan_text('AUTH_TOKEN = "boundary_token_55aa66bb"', "r.py").findings
    assert calculate_risk_score(one_medium) == 10
    many = scan_text("\n".join(f'PASSWORD_{i} = "BoundaryPass#{i:04d}"' for i in range(10)), "r.py").findings
    assert calculate_risk_score(many) == 100  # 10 x 25 capped at 100


def test_mask_source_hides_detected_values(vulnerable_code):
    from conftest import VULNERABLE_SECRETS

    result = scan_text(vulnerable_code, "vulnerable_sample.py")
    masked = mask_source(vulnerable_code, result.findings)
    for secret in VULNERABLE_SECRETS:
        assert secret not in masked
    assert len(masked.split("\n")) == len(vulnerable_code.split("\n"))
