"""Security tests for SecretShield itself: input handling, masking,
no execution, no persistence, no network, safe output."""

import json
import socket
import subprocess
import sys

import pytest
from conftest import ROOT, SAMPLES, VULNERABLE_SECRETS

from reporting import build_report, report_to_html, report_to_json
from scanner import scan_file, scan_text
from utils import MAX_INPUT_BYTES, ScanError, safe_filename


def test_unsupported_extension_is_rejected(tmp_path):
    path = tmp_path / "program.exe"
    path.write_bytes(b"MZ fake")
    with pytest.raises(ScanError, match="Unsupported file type"):
        scan_file(path)
    with pytest.raises(ScanError, match="Unsupported file type"):
        scan_text('PASSWORD = "x"', "notes.docx")


def test_nonexistent_file_is_reported_safely(tmp_path):
    with pytest.raises(ScanError, match="File not found"):
        scan_file(tmp_path / "missing.py")


def test_directory_is_rejected(tmp_path):
    folder = tmp_path / "folder.py"
    folder.mkdir()
    with pytest.raises(ScanError, match="Not a regular file"):
        scan_file(folder)


def test_oversized_file_is_rejected_before_reading(tmp_path):
    path = tmp_path / "big.py"
    path.write_bytes(b"#" * (MAX_INPUT_BYTES + 1))
    with pytest.raises(ScanError, match="too large"):
        scan_file(path)


def test_file_at_exact_limit_is_accepted(tmp_path):
    path = tmp_path / "limit.txt"
    path.write_bytes(b"a" * MAX_INPUT_BYTES)
    assert scan_file(path).findings == []


def test_oversized_pasted_text_is_rejected():
    with pytest.raises(ScanError, match="too large"):
        scan_text("x" * (MAX_INPUT_BYTES + 10), "paste.py")


def test_binary_file_is_rejected(tmp_path):
    path = tmp_path / "data.txt"
    path.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    with pytest.raises(ScanError, match="binary"):
        scan_file(path)


def test_invalid_utf8_is_rejected(tmp_path):
    path = tmp_path / "latin.py"
    path.write_bytes(b"PASSWORD = '\xff\xfe\xfa invalid'")
    with pytest.raises(ScanError, match="not valid UTF-8"):
        scan_file(path)


def test_malformed_content_does_not_crash():
    malformed = 'def broken(:\n    PASSWORD = "Malformed#Pass99\n"""unterminated\n{{{{ ]]]] \x0b\x0c\n'
    result = scan_text(malformed, "broken.py")
    assert isinstance(result.findings, list)


def test_unusual_filenames_are_sanitized():
    cleaned = safe_filename("../../etc/<script>alert(1)</script>.py")
    assert "/" not in cleaned and "<" not in cleaned and ">" not in cleaned
    assert cleaned.endswith(".py")
    assert safe_filename("C:\\Users\\someone\\secret config.env") == "secret config.env"
    assert len(safe_filename("a" * 500 + ".py")) <= 100


def test_scanned_code_is_never_executed(tmp_path):
    marker = tmp_path / "executed.txt"
    hostile = (
        f"open(r'{marker}', 'w').write('ran')\n"
        "import sys; sys.exit(3)\n"
        "raise RuntimeError('should never run')\n"
        'API_KEY = "exec_check_key_1a2b3c4d"\n'
    )
    path = tmp_path / "hostile.py"
    path.write_text(hostile, encoding="utf-8")
    result = scan_file(path)
    assert not marker.exists()
    assert [f.rule_id for f in result.findings] == ["SS002"]


def test_scanning_does_not_modify_or_copy_files(tmp_path):
    path = tmp_path / "input.py"
    content = 'DB_PASSWORD = "NoCopyPass#2026"\n'
    path.write_text(content, encoding="utf-8")
    before = sorted(p.name for p in tmp_path.iterdir())
    scan_file(path)
    assert sorted(p.name for p in tmp_path.iterdir()) == before
    assert path.read_text(encoding="utf-8") == content


def test_scanner_makes_no_network_connections(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    assert scan_file(SAMPLES / "vulnerable_sample.py").findings


def test_findings_never_contain_raw_secrets(vulnerable_code):
    result = scan_text(vulnerable_code, "vulnerable_sample.py")
    serialized = json.dumps(result.to_dict())
    for secret in VULNERABLE_SECRETS:
        assert secret not in serialized
        assert all(secret not in repr(f) for f in result.findings)
    assert all(f.masked_secret.count("*") >= 8 or "redacted" in f.masked_secret for f in result.findings)
    assert "span" not in serialized


def test_error_messages_do_not_echo_content():
    secret = "ErrorLeakCheckPass#77"
    with pytest.raises(ScanError) as info:
        scan_text(f'PASSWORD = "{secret}"', "file.exe")
    assert secret not in str(info.value)


def test_json_and_html_reports_contain_no_secrets(vulnerable_code):
    report = build_report(scan_text(vulnerable_code, "vulnerable_sample.py"))
    for text in (report_to_json(report), report_to_html(report)):
        for secret in VULNERABLE_SECRETS:
            assert secret not in text


def test_html_report_escapes_user_controlled_content():
    report = build_report(scan_text('API_KEY = "html_escape_key_123456"', "safe.py"))
    report["scan"]["filename"] = "<img src=x onerror=alert(1)>.py"
    report["scan"]["warnings"] = ["<script>alert('x')</script>"]
    output = report_to_html(report)
    assert "<img src=x" not in output
    assert "<script>alert" not in output
    assert "&lt;img src=x onerror=alert(1)&gt;" in output
    assert "<script" not in output.lower()


def test_cli_output_contains_no_raw_secrets():
    completed = subprocess.run(
        [sys.executable, "cli.py", "scan", "samples/vulnerable_sample.py"],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert completed.returncode == 1
    for secret in VULNERABLE_SECRETS:
        assert secret not in completed.stdout + completed.stderr


def test_cli_refuses_to_overwrite_input(tmp_path):
    path = tmp_path / "in.py"
    path.write_text('API_KEY = "overwrite_check_key_77"\n', encoding="utf-8")
    completed = subprocess.run(
        [sys.executable, str(ROOT / "cli.py"), "scan", str(path), "--output", str(path)],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert completed.returncode == 2
    assert path.read_text(encoding="utf-8") == 'API_KEY = "overwrite_check_key_77"\n'


def test_engine_has_no_dangerous_calls():
    for name in ("scanner.py", "rules.py", "utils.py", "models.py", "remediation.py", "reporting.py", "cli.py", "app.py"):
        source = (ROOT / name).read_text(encoding="utf-8")
        for pattern in ("eval(", "exec(", "shell=True", "pickle", "yaml.load(", "__import__("):
            assert pattern not in source, f"{pattern} found in {name}"
