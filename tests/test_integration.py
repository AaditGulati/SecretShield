"""End-to-end checks through the CLI and the Streamlit app (AppTest, no browser)."""

import json
import subprocess
import sys

from conftest import ROOT, SAMPLES, VULNERABLE_SECRETS

from scanner import scan_file


def run_cli(*args):
    return subprocess.run([sys.executable, "cli.py", *args], cwd=ROOT, capture_output=True, text=True, timeout=60)


def test_cli_vulnerable_sample(ground_truth):
    completed = run_cli("scan", "samples/vulnerable_sample.py")
    expected = len(ground_truth["samples"]["vulnerable_sample.py"]["expected"])
    assert completed.returncode == 1
    assert f"Findings     : {expected}" in completed.stdout
    assert "Heuristic risk score" in completed.stdout


def test_cli_secure_sample():
    completed = run_cli("scan", "samples/secure_sample.py")
    assert completed.returncode == 0
    assert "Findings     : 0" in completed.stdout


def test_cli_mixed_sample_matches_ground_truth(ground_truth):
    completed = run_cli("scan", "samples/mixed_sample.py", "--json")
    report = json.loads(completed.stdout)
    found = {(f["line_number"], f["rule_id"]) for f in report["findings"]}
    expected = {(e["line"], e["rule_id"]) for e in ground_truth["samples"]["mixed_sample.py"]["expected"]}
    assert found == expected


def test_cli_saves_sanitized_json(tmp_path):
    output = tmp_path / "out" / "scan.json"
    completed = run_cli("scan", "samples/vulnerable_sample.py", "--output", str(output))
    assert completed.returncode == 1
    text = output.read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["summary"]["total_findings"] == len(data["findings"]) > 0
    for secret in VULNERABLE_SECRETS:
        assert secret not in text


def test_cli_rejects_unsupported_file():
    completed = run_cli("scan", "requirements-dev.txt.bak")
    assert completed.returncode == 2
    assert "Unsupported file type" in completed.stderr


def test_all_samples_scan_without_errors():
    for path in SAMPLES.iterdir():
        if path.suffix in (".py", ".json", ".env") and path.name != "ground_truth.json":
            assert isinstance(scan_file(path).findings, list)


def test_streamlit_app_demo_flow():
    from streamlit.testing.v1 import AppTest

    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)
    at.run()
    assert not at.exception
    next(b for b in at.button if b.label == "Run synthetic vulnerable demo").click().run()
    assert at.session_state.nav == "Findings"
    expected = len(scan_file(SAMPLES / "vulnerable_sample.py").findings)
    total = next(m for m in at.metric if m.label == "Total findings")
    assert str(total.value) == str(expected)
    page_text = " ".join(str(md.value) for md in at.markdown)
    for secret in VULNERABLE_SECRETS:
        assert secret not in page_text


def test_streamlit_app_empty_input_validation():
    from streamlit.testing.v1 import AppTest

    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)
    at.session_state.nav = "Scan Source Code"
    at.run()
    next(b for b in at.button if b.label == "Scan source code").click().run()
    assert any("No source code to scan" in str(err.value) for err in at.error)
