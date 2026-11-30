"""Rule-level tests: each category, name matching, filters, entropy."""

import time

import pytest

import rules
from scanner import scan_text
from utils import shannon_entropy


@pytest.mark.parametrize(
    "code, rule_id",
    [
        ('DB_PASSWORD = "UnitTestPassw0rd!"', "SS001"),
        ('API_KEY = "unit_test_api_key_7c1e9a"', "SS002"),
        ('AUTH_TOKEN = "unit_test_token_44d0b2f1"', "SS003"),
        ('KEY = """-----BEGIN PRIVATE KEY-----\nVGVzdCBvbmx5IG5vdCBhIHJlYWwga2V5\n-----END PRIVATE KEY-----"""', "SS004"),
        ('DATABASE_URL = "postgresql://unit_user:UnitDbPass42@db.unit.invalid/app"', "SS005"),
    ],
    ids=["password", "api_key", "auth_token", "private_key", "database_url"],
)
def test_each_category_is_detected(code, rule_id):
    findings = scan_text(code, "case.py").findings
    assert [f.rule_id for f in findings] == [rule_id]
    assert findings[0].line_number == 1
    assert findings[0].cwe_reference == "CWE-798"


@pytest.mark.parametrize(
    "name, expected",
    [
        ("DB_PASSWORD", "SS001"), ("adminPassword", "SS001"), ("passwd", "SS001"),
        ("apiKey", "SS002"), ("client_secret", "SS002"), ("SERVICE_API_KEY", "SS002"),
        ("access_token", "SS003"), ("bearerToken", "SS003"), ("GITHUB_TOKEN", "SS003"),
        ("PASSWORD_MIN_LENGTH", None), ("API_KEY_HEADER", None), ("DB_PASSWORD_FILE", None),
        ("TOKEN_TYPE", None), ("username", None), ("monkey", None),
    ],
)
def test_name_rules(name, expected):
    assert rules.match_name_rule(name) == expected


@pytest.mark.parametrize(
    "value",
    ["", "   ", "None", "null", "${DB_PASSWORD}", "$API_KEY", "%API_KEY%", "{{ token }}",
     "<YOUR_API_KEY>", "********", "xxxxxxxx", "your_api_key_here", "paste-token-here", "DB_PASSWORD"],
)
def test_placeholder_values_are_ignored(value):
    assert rules.is_ignored_value(value) is not None


@pytest.mark.parametrize("value", ["DemoOnlyPassword123", "test_api_key_8f7d2c", "$uperSecret9", "example-Pass-2026"])
def test_values_containing_test_or_example_are_not_ignored(value):
    # Real credentials can contain words like "test" or "example".
    assert rules.is_ignored_value(value) is None


def test_private_key_marker_without_material_is_low_severity():
    findings = scan_text('ok = text.startswith("-----BEGIN PRIVATE KEY-----")', "check.py").findings
    assert len(findings) == 1
    assert findings[0].rule_id == "SS004"
    assert findings[0].severity == "LOW"


def test_connection_string_with_placeholder_password_is_ignored():
    assert scan_text('DSN = "postgresql://${DB_USER}:${DB_PASS}@localhost/app"', "x.py").findings == []


def test_local_connection_string_is_medium_severity():
    finding = scan_text('URL = "mysql://dev:LocalDevPass77@localhost/app"', "x.py").findings[0]
    assert finding.severity == "MEDIUM"


def test_shannon_entropy_values():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == pytest.approx(1.0)
    assert shannon_entropy("abcd") == pytest.approx(2.0)


def test_regex_performance_on_pathological_input():
    nasty = ("password" + "=" * 3000 + "a" * 3000 + "\n") * 50 + ("x" * 9000) + "\n"
    start = time.perf_counter()
    result = scan_text(nasty, "slow.txt")
    assert time.perf_counter() - start < 3.0
    assert any("longer than" in w for w in result.warnings)
