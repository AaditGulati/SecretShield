"""Public demo mode: detection logic and server-side input restrictions."""

import pytest

from conftest import ROOT, SAMPLES, VULNERABLE_SECRETS
from deployment import PUBLIC_DEMO_ENV, is_public_demo
from utils import read_text_file

LOCAL_PATHS = ("D:/SecretShield/deployment.py", "D:/SecretShield")


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", " on "])
def test_env_var_enables_public_mode(value):
    assert is_public_demo({PUBLIC_DEMO_ENV: value}, LOCAL_PATHS, None)


@pytest.mark.parametrize("value", ["", "0", "false", "no", "local"])
def test_env_var_other_values_keep_local_mode(value):
    assert not is_public_demo({PUBLIC_DEMO_ENV: value}, LOCAL_PATHS, None)


def test_plain_local_session_is_local_mode():
    assert not is_public_demo({}, LOCAL_PATHS, None)


@pytest.mark.parametrize("environ, paths", [
    ({}, ("/mount/src/secretshield/deployment.py", "/mount/src/secretshield")),
    ({}, ("/home/x/deployment.py", "/mount/src/secretshield")),
    ({"HOME": "/home/adminuser"}, LOCAL_PATHS),
    ({"HOSTNAME": "streamlit"}, LOCAL_PATHS),
])
def test_community_cloud_is_detected(environ, paths):
    assert is_public_demo(environ, paths, None)


@pytest.mark.parametrize("ip", ["192.168.1.20", "10.0.0.5", "fe80::1", "unknown"])
def test_non_loopback_client_gets_public_mode(ip):
    assert is_public_demo({}, LOCAL_PATHS, ip)


# ---------------------------------------------------------------------------
# AppTest checks
# ---------------------------------------------------------------------------

VISITOR_CODE = 'API_KEY = "visitor_supplied_value_9f8e7d6c5b4a"\n'


def _app(monkeypatch, public: bool, page: str = "Scan Source Code"):
    from streamlit.testing.v1 import AppTest

    if public:
        monkeypatch.setenv(PUBLIC_DEMO_ENV, "1")
    else:
        monkeypatch.delenv(PUBLIC_DEMO_ENV, raising=False)
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)
    at.session_state.nav = page
    at.run()
    assert not at.exception
    return at


def _click(at, label):
    next(b for b in at.button if b.label == label).click().run()
    assert not at.exception


def _page_text(at) -> str:
    return " ".join(str(m.value) for m in at.markdown) + " ".join(str(c.value) for c in at.code)


def test_local_mode_keeps_paste_and_upload(monkeypatch):
    at = _app(monkeypatch, public=False)
    assert [t.label for t in at.text_area] == ["Source code"]
    assert len(at.get("file_uploader")) == 1


def test_public_mode_has_no_code_inputs(monkeypatch):
    at = _app(monkeypatch, public=True)
    assert len(at.text_area) == 0
    assert len(at.text_input) == 0
    assert len(at.get("file_uploader")) == 0
    assert "Pasting and uploading code are disabled" in _page_text(at)


def test_public_mode_ignores_injected_session_code(monkeypatch):
    at = _app(monkeypatch, public=True)
    at.session_state.paste_input = VISITOR_CODE
    at.session_state.paste_filename = "visitor.py"
    _click(at, "Scan source code")
    assert at.session_state.scan is None
    assert any("Choose one of the synthetic demo samples" in str(err.value) for err in at.error)


def test_public_mode_scans_bundled_sample_not_session_text(monkeypatch):
    at = _app(monkeypatch, public=True)
    _click(at, "Load vulnerable demo sample")
    at.session_state.paste_input = VISITOR_CODE
    _click(at, "Scan source code")
    scan = at.session_state.scan
    assert scan.filename == "vulnerable_sample.py"
    assert len(scan.findings) == 11
    assert at.session_state.source_code == read_text_file(SAMPLES / "vulnerable_sample.py")


def test_public_mode_rejects_tampered_sample_name(monkeypatch):
    at = _app(monkeypatch, public=True)
    at.session_state.demo_sample = "../app.py"
    _click(at, "Scan source code")
    assert at.session_state.scan is None


def test_public_mode_rescan_accepts_only_builtin_versions(monkeypatch):
    at = _app(monkeypatch, public=True, page="Overview")
    _click(at, "Run synthetic vulnerable demo")
    at.session_state.nav = "Remediation & Verification"
    at.run()
    assert len(at.text_area) == 0

    at.session_state.corrected_editor = VISITOR_CODE
    _click(at, "Run verification rescan")
    assert at.session_state.comparison is None
    assert "only verifies the built-in versions" in at.session_state.rescan_error

    _click(at, "Apply suggested secure replacements")
    _click(at, "Run verification rescan")
    assert at.session_state.comparison["after_total"] == 3

    _click(at, "Load secure reference version")
    _click(at, "Run verification rescan")
    assert at.session_state.comparison["after_total"] == 0


def test_public_mode_pages_never_show_raw_sample_values(monkeypatch):
    at = _app(monkeypatch, public=True)
    _click(at, "Load vulnerable demo sample")
    _click(at, "Scan source code")
    pages_text = [_page_text(at)]
    for page in ("Findings", "Remediation & Verification", "Security Report"):
        at.session_state.nav = page
        at.run()
        assert not at.exception
        pages_text.append(_page_text(at))
    joined = " ".join(pages_text)
    assert "Public demo mode" in joined
    for secret in VULNERABLE_SECRETS:
        assert secret not in joined
