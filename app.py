"""SecretShield - Streamlit interface.

Run locally:  python -m streamlit run app.py --server.address 127.0.0.1
The app reuses the same engine as the CLI (scanner.py, remediation.py,
reporting.py). Source code stays in the in-memory Streamlit session only.
When hosted (see deployment.py) it runs in public demo mode and scans only
the bundled synthetic samples.
"""

from __future__ import annotations

import difflib
import json
from html import escape
from pathlib import Path

import streamlit as st

import deployment
import rules
from remediation import apply_fixes, compare_scans, get_guidance, suggest_fix
from reporting import LIMITATIONS, SECURITY_CONTROLS, build_report, report_to_html, report_to_json
from scanner import RISK_SCORE_FORMULA, SEVERITY_WEIGHTS, __version__, generate_summary, mask_source, scan_text
from utils import MAX_INPUT_BYTES, SUPPORTED_EXTENSIONS, ScanError, check_size, decode_bytes, read_text_file, safe_filename, validate_extension

APP_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = APP_DIR / "samples"
COMPARISON_FILE = APP_DIR / "evidence" / "comparison" / "comparison_results.json"
DEMO_SAMPLES = {
    "vulnerable": "vulnerable_sample.py",
    "secure": "secure_sample.py",
    "mixed": "mixed_sample.py",
    "false_positive": "false_positive_sample.py",
}
PAGES = ["Overview", "Scan Source Code", "Findings", "Remediation & Verification", "Security Report", "About & Methodology"]
SEVERITY_COLORS = {"HIGH": "#ef4444", "MEDIUM": "#f59e0b", "LOW": "#60a5fa"}

LOGO_SVG = (
    '<svg width="40" height="40" viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="SecretShield logo">'
    '<path d="M32 4 L56 13 V30 C56 45 46 55 32 60 C18 55 8 45 8 30 V13 Z" fill="#0f2f2e" stroke="#14b8a6" stroke-width="3"/>'
    '<circle cx="32" cy="27" r="7" fill="#14b8a6"/><rect x="29" y="31" width="6" height="13" rx="2" fill="#14b8a6"/></svg>'
)

st.set_page_config(page_title="SecretShield", page_icon="\U0001F6E1", layout="wide", initial_sidebar_state="expanded")


# ---------------------------------------------------------------------------
# Small helpers. Every dynamic value placed in HTML goes through e().
# ---------------------------------------------------------------------------

def e(value) -> str:
    return escape(str(value), quote=True)


def html(markup: str) -> None:
    st.markdown(markup, unsafe_allow_html=True)


def badge(level: str) -> str:
    level = level if level in SEVERITY_COLORS else "LOW"
    return f'<span class="ss-badge ss-{level}">{level}</span>'


def conf_badge(level: str) -> str:
    return f'<span class="ss-badge ss-conf">{e(level)} confidence</span>'


def page_header(title: str, subtitle: str) -> None:
    html(f'<div class="ss-page-title">{e(title)}</div><div class="ss-page-sub">{e(subtitle)}</div>')


def load_css() -> None:
    css = (APP_DIR / "assets" / "styles.css").read_text(encoding="utf-8")
    html(f"<style>{css}</style>")


def public_mode() -> bool:
    try:
        client_ip = st.context.ip_address
    except Exception:
        client_ip = "unknown"
    if client_ip is not None and not isinstance(client_ip, str):
        # Only AppTest's mocked runtime yields a non-string; a served session always has str or None.
        client_ip = None
    return deployment.is_public_demo(client_ip=client_ip)


def masked_preview(code: str, filename: str) -> str:
    return mask_source(code, scan_text(code, filename).findings)


# ---------------------------------------------------------------------------
# Session state and callbacks
# ---------------------------------------------------------------------------

DEFAULTS = {
    "nav": "Overview", "paste_input": "", "paste_filename": "pasted_code.py", "loaded_text": None,
    "loaded_label": "", "source_code": None, "source_label": "", "scan": None, "input_error": None,
    "notice": None, "corrected_editor": "", "rescanned_code": None, "rescan": None, "comparison": None,
    "fix_info": None, "rescan_error": None, "upload_nonce": 0, "demo_sample": None,
}


def init_state() -> None:
    for key, value in DEFAULTS.items():
        st.session_state.setdefault(key, value)
    # Streamlit drops widget values when their page is not rendered;
    # re-assigning keeps the pasted code and the workspace across navigation.
    for key in ("paste_input", "paste_filename", "corrected_editor"):
        st.session_state[key] = st.session_state[key]


def go(page: str) -> None:
    st.session_state.nav = page


def load_demo(kind: str) -> None:
    name = DEMO_SAMPLES[kind]
    try:
        text = read_text_file(SAMPLES_DIR / name)
    except ScanError as exc:
        st.session_state.input_error = str(exc)
        return
    st.session_state.paste_input = text
    st.session_state.paste_filename = name
    st.session_state.loaded_text = text
    st.session_state.loaded_label = f"Synthetic demo sample: {name}"
    st.session_state.demo_sample = name
    st.session_state.input_error = None
    st.session_state.notice = f"Loaded synthetic demo sample '{name}'. Every credential in it is fake and non-functional."


def on_upload() -> None:
    uploaded = st.session_state.get(f"upload_{st.session_state.upload_nonce}")
    if uploaded is None:
        return
    if public_mode():
        st.session_state.input_error = "Uploads are disabled in public demo mode."
        return
    try:
        name = safe_filename(uploaded.name)
        validate_extension(name)
        check_size(uploaded.size)
        text = decode_bytes(uploaded.getvalue())
    except ScanError as exc:
        st.session_state.input_error = str(exc)
        st.session_state.notice = None
        return
    st.session_state.paste_input = text
    st.session_state.paste_filename = name
    st.session_state.loaded_text = text
    st.session_state.loaded_label = f"Uploaded file: {name}"
    st.session_state.input_error = None
    st.session_state.notice = f"Loaded '{name}' ({uploaded.size:,} bytes). Review it below, then select Scan source code."


def run_scan() -> None:
    if public_mode():
        run_public_scan()
        return
    code = st.session_state.paste_input or ""
    name = st.session_state.paste_filename or "pasted_code.py"
    if not code.strip():
        st.session_state.input_error = "No source code to scan. Paste code, upload a file or load a demo sample first."
        st.session_state.notice = None
        return
    try:
        result = scan_text(code, name)
    except ScanError as exc:
        st.session_state.input_error = str(exc)
        st.session_state.notice = None
        return
    label = st.session_state.loaded_label if code == st.session_state.loaded_text else "Pasted code"
    st.session_state.update(
        scan=result, source_code=code, source_label=label, input_error=None, notice=None,
        rescan=None, comparison=None, fix_info=None, rescan_error=None, rescanned_code=None,
        corrected_editor=code,
    )


def run_public_scan() -> None:
    # Session text is ignored: the sample is re-read from the bundled file on the server.
    name = st.session_state.demo_sample
    if name not in DEMO_SAMPLES.values():
        st.session_state.input_error = "Choose one of the synthetic demo samples first. Public demo mode scans nothing else."
        st.session_state.notice = None
        return
    code = read_text_file(SAMPLES_DIR / name)
    st.session_state.update(
        scan=scan_text(code, name), source_code=code, source_label=f"Synthetic demo sample: {name}",
        input_error=None, notice=None, rescan=None, comparison=None, fix_info=None, rescan_error=None,
        rescanned_code=None, corrected_editor=code,
    )


def public_rescan_candidates() -> list[str]:
    source = st.session_state.source_code
    candidates = [source, apply_fixes(source, st.session_state.scan.findings)["code"]]
    if st.session_state.scan.filename == DEMO_SAMPLES["vulnerable"]:
        candidates.append(read_text_file(SAMPLES_DIR / DEMO_SAMPLES["secure"]))
    return candidates


def quick_demo() -> None:
    load_demo("vulnerable")
    run_scan()
    if st.session_state.scan is not None:
        go("Findings")


def clear_session() -> None:
    nonce = st.session_state.upload_nonce + 1
    page = st.session_state.nav
    for key in list(st.session_state.keys()):
        del st.session_state[key]
    init_state()
    st.session_state.upload_nonce = nonce
    st.session_state.nav = page
    st.session_state.notice = "Session cleared. Source code, findings and reports were removed from memory."


def apply_suggestions() -> None:
    result = apply_fixes(st.session_state.source_code, st.session_state.scan.findings)
    st.session_state.corrected_editor = result["code"]
    st.session_state.fix_info = result


def reset_workspace() -> None:
    st.session_state.corrected_editor = st.session_state.source_code
    st.session_state.fix_info = None


def load_secure_reference() -> None:
    st.session_state.corrected_editor = read_text_file(SAMPLES_DIR / DEMO_SAMPLES["secure"])
    st.session_state.fix_info = {"reference": True}


def run_rescan() -> None:
    code = st.session_state.corrected_editor or ""
    if not code.strip():
        st.session_state.rescan_error = "The corrected code is empty. Deleting all code is not a remediation; restore the code and fix the findings."
        return
    if public_mode() and code not in public_rescan_candidates():
        st.session_state.rescan_error = ("Public demo mode only verifies the built-in versions: the original sample, "
                                         "the suggested replacements or the secure reference.")
        return
    try:
        after = scan_text(code, st.session_state.scan.filename)
    except ScanError as exc:
        st.session_state.rescan_error = str(exc)
        return
    st.session_state.rescan = after
    st.session_state.rescanned_code = code
    st.session_state.comparison = compare_scans(st.session_state.scan, after)
    st.session_state.rescan_error = None


# ---------------------------------------------------------------------------
# Shared rendering pieces
# ---------------------------------------------------------------------------

def severity_bars(summary: dict) -> str:
    total = max(summary["total_findings"], 1)
    rows = []
    for level in ("HIGH", "MEDIUM", "LOW"):
        count = summary["by_severity"][level]
        width = round(count / total * 100)
        rows.append(
            f'<div class="ss-bar-row"><div class="ss-bar-label">{level}</div>'
            f'<div class="ss-bar-track"><div class="ss-bar-fill" style="width:{width}%;background:{SEVERITY_COLORS[level]}"></div></div>'
            f'<div class="ss-bar-val">{count}</div></div>'
        )
    return '<div class="ss-bars"><div class="ss-muted">Severity distribution</div>' + "".join(rows) + "</div>"


def risk_card(summary: dict) -> str:
    score = summary["risk_score"]
    color = "#10b981" if score == 0 else "#60a5fa" if score < 25 else "#f59e0b" if score < 50 else "#ef4444"
    return (
        f'<div class="ss-risk"><div class="ss-risk-label">SecretShield heuristic risk indicator</div>'
        f'<div class="ss-risk-score" style="color:{color}">{score}<span style="font-size:1rem;color:#94a3b8"> / 100</span></div>'
        f'<div><span class="ss-badge ss-conf">{e(summary["risk_level"])}</span></div>'
        f'<div class="ss-risk-label" style="margin-top:6px">Rules triggered: {summary["rules_triggered_count"]} of {summary["supported_rules_count"]}'
        f' &middot; not a CVSS score</div></div>'
    )


def summary_metrics(summary: dict) -> None:
    cols = st.columns(5)
    cols[0].metric("Total findings", summary["total_findings"])
    cols[1].metric("High severity", summary["by_severity"]["HIGH"])
    cols[2].metric("Medium severity", summary["by_severity"]["MEDIUM"])
    cols[3].metric("Low severity", summary["by_severity"]["LOW"])
    cols[4].metric("Heuristic risk score", f"{summary['risk_score']}/100")


def findings_table(findings: list) -> str:
    if not findings:
        return '<div class="ss-note">No findings match the current filter.</div>'
    rows = "".join(
        f"<tr><td>{e(f.finding_id)}</td><td>{e(f.rule_id)}</td><td>{e(f.vulnerability_type)}</td>"
        f"<td>{e(f.line_number)}</td><td><span class='ss-mono'>{e(f.variable_name or '-')}</span></td>"
        f"<td>{badge(f.severity)}</td><td>{e(f.confidence)}</td><td><code>{e(f.masked_secret)}</code></td></tr>"
        for f in findings
    )
    return (
        '<table class="ss-table"><tr><th>ID</th><th>Rule</th><th>Category</th><th>Line</th><th>Variable</th>'
        f"<th>Severity</th><th>Confidence</th><th>Masked value</th></tr>{rows}</table>"
    )


def dict_findings_table(items: list[dict]) -> str:
    if not items:
        return '<div class="ss-muted">None.</div>'
    rows = "".join(
        f"<tr><td>{e(i['rule_id'])}</td><td>{e(i['vulnerability_type'])}</td><td>{e(i['line_number'])}</td>"
        f"<td><span class='ss-mono'>{e(i['variable_name'] or '-')}</span></td><td>{badge(i['severity'])}</td>"
        f"<td><code>{e(i['masked_secret'])}</code></td></tr>"
        for i in items
    )
    return ('<table class="ss-table"><tr><th>Rule</th><th>Category</th><th>Line</th><th>Variable</th>'
            f"<th>Severity</th><th>Masked value</th></tr>{rows}</table>")


def no_scan_state(message: str) -> None:
    html(f'<div class="ss-note">{e(message)}</div>')
    c1, c2, _ = st.columns([1.2, 1.4, 3])
    c1.button("Go to scanner", on_click=go, args=("Scan Source Code",), icon=":material/search:")
    c2.button("Run synthetic demo", on_click=quick_demo, icon=":material/play_arrow:", key=f"demo_{message[:12]}")


def safe_report_name(filename: str, ext: str) -> str:
    stem = Path(safe_filename(filename)).name.replace(".", "_")
    return f"secretshield_report_{stem}.{ext}"


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

def render_sidebar() -> None:
    with st.sidebar:
        html(f'<div class="ss-brand">{LOGO_SVG}<div><div class="ss-brand-name">SecretShield</div>'
             f'<div class="ss-brand-tag">Explainable secret detection &amp; remediation</div></div></div>')
        st.write("")
        st.radio("Navigation", PAGES, key="nav")
        scan = st.session_state.scan
        if scan is not None:
            summary = generate_summary(scan.findings)
            status = (f"<b>Current scan</b><br>{e(scan.filename)}<br>{summary['total_findings']} findings &middot; "
                      f"risk {summary['risk_score']}/100")
            if st.session_state.comparison:
                status += f"<br>After fix: {st.session_state.comparison['after_total']} findings"
        else:
            status = "<b>Current scan</b><br>No code scanned in this session."
        html(f'<div class="ss-side-status">{status}</div>')
        st.write("")
        if public_mode():
            html('<div class="ss-side-status ss-mode-public"><b>Public demo mode</b><br>Hosted on Streamlit Community Cloud. '
                 'Only built-in synthetic samples can be scanned; pasting and uploading code are disabled.</div>')
        else:
            html('<div class="ss-side-status ss-mode-local"><b>Local mode</b><br>Code is processed in this local session only. '
                 'Nothing is uploaded to external services or written to disk.</div>')
        st.caption(f"SecretShield v{__version__} - academic prototype")


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

def page_overview() -> None:
    public = public_mode()
    html(
        f'<div class="ss-hero"><div class="ss-eyebrow">Application security &middot; {"Public demo" if public else "Local-first"}</div>'
        '<h1>SecretShield</h1>'
        '<p>Find hardcoded passwords, API keys, tokens, private keys and database credentials in source code, '
        'understand why each one is risky, fix it with guided suggestions and verify the fix with a rescan.</p></div>'
    )
    steps = [
        ("Detect", "Rule-based scan with context checks"),
        ("Explain", "Plain-language risk for each finding"),
        ("Fix", "Secure replacements and guidance"),
        ("Verify", "Rescan and compare before/after"),
        ("Report", "Sanitized JSON and HTML export"),
    ]
    html('<div class="ss-steps">' + "".join(
        f'<div class="ss-step"><div class="ss-step-num">STEP {i}</div><b>{name}</b><span>{text}</span></div>'
        for i, (name, text) in enumerate(steps, start=1)) + "</div>")

    c1, c2, c3 = st.columns([1.6, 1.3, 3])
    c1.button("Run synthetic vulnerable demo", type="primary", on_click=quick_demo, icon=":material/play_arrow:")
    c2.button("Try other synthetic samples" if public else "Scan your own code", on_click=go,
              args=("Scan Source Code",), icon=":material/search:")
    c3.caption("The demo uses a clearly labelled synthetic file. All credentials in it are fake.")

    html('<div class="ss-section">Supported detection rules</div>')
    cols = st.columns(5)
    for col, rule in zip(cols, rules.RULES.values()):
        col.markdown(
            f'<div class="ss-card"><div class="ss-rule">{rule.rule_id} &middot; {rule.cwe_reference}</div>'
            f'<h4>{e(rule.vulnerability_type)}</h4><p>{e(rule.description)}</p></div>',
            unsafe_allow_html=True,
        )

    left, right = st.columns(2)
    with left:
        html('<div class="ss-section">Current session</div>')
        scan = st.session_state.scan
        if scan is None:
            html('<div class="ss-card"><p>No scan has been run in this session yet. Start with the synthetic demo '
                 + ('or open the scanner to choose another synthetic sample.' if public else
                    'or open the scanner to paste or upload code.') + '</p></div>')
        else:
            summary = generate_summary(scan.findings)
            after = st.session_state.comparison
            extra = (f"<br>Verification rescan: <b>{after['after_total']}</b> findings remaining, "
                     f"risk {after['after_risk_score']}/100" if after else "")
            html(f'<div class="ss-card"><h4>{e(scan.filename)}</h4><p>{e(st.session_state.source_label)}<br>'
                 f'Findings: <b>{summary["total_findings"]}</b> (HIGH {summary["by_severity"]["HIGH"]}, '
                 f'MEDIUM {summary["by_severity"]["MEDIUM"]}, LOW {summary["by_severity"]["LOW"]})<br>'
                 f'Heuristic risk score: <b>{summary["risk_score"]}/100</b>{extra}</p></div>')
    with right:
        html('<div class="ss-section">Privacy and safety</div>')
        privacy = deployment.PUBLIC_PRIVACY if public else deployment.LOCAL_PRIVACY
        html(f'<div class="ss-card" id="ss-privacy"><p>{e(privacy)}<br>Scanned code is treated as text and never executed. '
             'Detected values are masked in every view and report. '
             'Results are heuristic: zero findings does not prove code is secure.</p></div>')


def sample_buttons() -> None:
    st.caption("Synthetic demo samples (fake credentials only)")
    st.button("Load vulnerable demo sample", on_click=load_demo, args=("vulnerable",), width="stretch", icon=":material/bug_report:")
    st.button("Load secure demo sample", on_click=load_demo, args=("secure",), width="stretch", icon=":material/verified_user:")
    st.button("Load mixed sample", on_click=load_demo, args=("mixed",), width="stretch", icon=":material/shuffle:")
    st.button("Load false-positive sample", on_click=load_demo, args=("false_positive",), width="stretch", icon=":material/rule:")


def scan_messages() -> None:
    if st.session_state.input_error:
        st.error(st.session_state.input_error, icon=":material/error:")
    elif st.session_state.notice:
        st.info(st.session_state.notice, icon=":material/info:")


def page_scan_public() -> None:
    page_header("Scan Source Code", "Public demo: choose one of the built-in synthetic samples, then run the scan.")
    scan_messages()
    left, right = st.columns([2.1, 1])
    with left:
        with st.container(key="public_notice"):
            html(f'<div class="ss-note"><b>Pasting and uploading code are disabled in this public demo.</b> '
                 f'{e(deployment.PUBLIC_PRIVACY)}</div>')
        name = st.session_state.demo_sample
        if name in DEMO_SAMPLES.values():
            st.caption(f"Selected sample: {name} (read-only preview, detected values masked)")
            text = read_text_file(SAMPLES_DIR / name)
            st.code(masked_preview(text, name), language=_lang(name), line_numbers=True, height=380)
        else:
            html('<div class="ss-card"><p>No sample selected yet. Load one of the synthetic samples on the right.</p></div>')
    with right:
        sample_buttons()
        st.write("")
        html('<div class="ss-card"><p><b>Input:</b> built-in synthetic samples only<br>'
             '<b>Processing:</b> in memory on the hosting server, never executed<br>'
             '<b>Your own code:</b> run SecretShield locally (see README)</p></div>')


def page_scan() -> None:
    if public_mode():
        page_scan_public()
    else:
        page_scan_local()
    scan_actions_and_result()


def page_scan_local() -> None:
    page_header("Scan Source Code", "Paste code, upload a file or load a synthetic demo sample, then run the scan.")
    scan_messages()

    left, right = st.columns([2.1, 1])
    with left:
        st.text_input("Source filename", key="paste_filename",
                      help="Used to choose the file format and shown in reports. Supported: " + ", ".join(SUPPORTED_EXTENSIONS))
        st.text_area("Source code", key="paste_input", height=380,
                     placeholder="Paste source code here, or load a demo sample from the right-hand panel.")
    with right:
        st.file_uploader("Upload a source file", key=f"upload_{st.session_state.upload_nonce}",
                         on_change=on_upload, max_upload_size=2,
                         help="Validated by SecretShield: supported extension, at most 1 MB, UTF-8 text.")
        html(f'<div class="ss-card"><p><b>Supported formats:</b> {e(" ".join(SUPPORTED_EXTENSIONS))}<br>'
             f'<b>Maximum size:</b> {MAX_INPUT_BYTES:,} bytes (1 MB)<br>'
             '<b>Processing:</b> in memory, never executed</p></div>')
        st.write("")
        sample_buttons()


def scan_actions_and_result() -> None:
    a1, a2, _ = st.columns([1.2, 1, 3])
    a1.button("Scan source code", type="primary", on_click=run_scan, icon=":material/radar:")
    a2.button("Clear session", on_click=clear_session, icon=":material/delete_sweep:")

    scan = st.session_state.scan
    if scan is not None:
        summary = generate_summary(scan.findings)
        with st.container(key="scan_result"):
            html(f'<div class="ss-section">Scan result &middot; {e(scan.filename)}</div>')
            html(f'<div class="ss-muted">{e(st.session_state.source_label)} &middot; {scan.lines_scanned} lines &middot; scanned {e(scan.scanned_at)}</div>')
            summary_metrics(summary)
            for warning in scan.warnings:
                st.warning(warning)
            if summary["total_findings"] == 0:
                st.success("No findings for the supported rules. This does not prove the code is secure.", icon=":material/check_circle:")
            st.button("Open findings dashboard", on_click=go, args=("Findings",), type="primary", icon=":material/dashboard:")


def page_findings() -> None:
    page_header("Findings", "Every detected value is masked. Severity = potential impact; confidence = strength of evidence.")
    scan = st.session_state.scan
    if scan is None:
        no_scan_state("No scan results yet. Scan some code first.")
        return
    summary = generate_summary(scan.findings)
    html(f'<div class="ss-muted">File: <b>{e(scan.filename)}</b> &middot; {e(st.session_state.source_label)} &middot; scanned {e(scan.scanned_at)}</div>')
    summary_metrics(summary)
    c1, c2 = st.columns([1.6, 1])
    c1.markdown(severity_bars(summary), unsafe_allow_html=True)
    c2.markdown(risk_card(summary), unsafe_allow_html=True)

    if not scan.findings:
        st.success("No findings for the supported rules. A zero result does not guarantee that the code is secure; "
                   "secrets in unsupported formats or names can be missed.", icon=":material/check_circle:")
        return

    f1, f2 = st.columns([1.3, 1])
    with f1:
        severity = st.segmented_control("Severity filter", ["All", "HIGH", "MEDIUM", "LOW"], default="All", key="sev_filter")
    with f2:
        categories = ["All categories"] + sorted({f.vulnerability_type for f in scan.findings})
        category = st.selectbox("Category filter", categories, key="cat_filter")
    shown = [f for f in scan.findings
             if (severity in (None, "All") or f.severity == severity)
             and (category == "All categories" or f.vulnerability_type == category)]

    with st.container(key="findings_table"):
        html(f'<div class="ss-section">Findings table ({len(shown)} of {len(scan.findings)} shown)</div>')
        html(findings_table(shown))

    html('<div class="ss-section">Finding details</div>')
    for f in shown:
        with st.expander(f"{f.finding_id} · {f.vulnerability_type} · line {f.line_number} · {f.severity}", key=f"exp_{f.finding_id}"):
            guidance = get_guidance(f)
            html(
                '<table class="ss-table">'
                f"<tr><th>Rule</th><td>{e(f.rule_id)} ({e(f.cwe_reference)})</td><th>Line / column</th><td>{f.line_number} / {f.column}</td></tr>"
                f"<tr><th>Severity</th><td>{badge(f.severity)}</td><th>Confidence</th><td>{conf_badge(f.confidence)}</td></tr>"
                f"<tr><th>Variable</th><td><span class='ss-mono'>{e(f.variable_name or '-')}</span></td>"
                f"<th>Masked value</th><td><code>{e(f.masked_secret)}</code></td></tr>"
                f"<tr><th>Context</th><td colspan='3'>{e(f.context_note or 'Literal value assigned to a credential-named variable.')}</td></tr>"
                "</table>"
            )
            html(f"<b>What was detected</b><br>{e(f.description)}<br><br><b>Why it is risky</b><br>{e(f.security_risk)}"
                 f"<br><br><b>Recommended fix</b><br>{e(guidance['fix'])}")
            st.code(guidance["example"], language=guidance["example_language"])
            st.button("Open remediation guidance", key=f"go_fix_{f.finding_id}", on_click=go,
                      args=("Remediation & Verification",), icon=":material/build:")


def page_remediation() -> None:
    page_header("Remediation & Verification", "Review the guidance, correct a copy of the code, then rescan to verify.")
    scan = st.session_state.scan
    if scan is None:
        no_scan_state("Nothing to remediate yet. Scan some code first.")
        return
    source = st.session_state.source_code

    with st.container(key="guidance"):
        html(f'<div class="ss-section">1 &middot; Remediation guidance ({len(scan.findings)} findings)</div>')
        if not scan.findings:
            st.success("The original scan has no findings for the supported rules.")
        for index, f in enumerate(scan.findings):
            g = get_guidance(f)
            suggestion = suggest_fix(source, f)
            with st.expander(f"Guidance: {f.finding_id} · {f.vulnerability_type} · line {f.line_number}",
                             expanded=index == 0, key=f"guide_{f.finding_id}"):
                html(f"<b>What was detected</b><br>{e(g['what'])}<br><br><b>Why it is dangerous</b><br>{e(g['why'])}"
                     "<br><br><b>Potential consequences</b><ul>" + "".join(f"<li>{e(c)}</li>" for c in g["consequences"]) + "</ul>"
                     f"<b>Recommended remediation</b><br>{e(g['fix'])}")
                c1, c2 = st.columns(2)
                with c1:
                    st.caption("Example secure replacement")
                    st.code(g["example"], language=g["example_language"])
                with c2:
                    st.caption("Suggested change for this line")
                    if suggestion["supported"]:
                        st.code(suggestion["replacement"], language=g["example_language"])
                    html(f'<div class="ss-muted">{e(suggestion["reason"])}</div>')
                html("<b>Secure coding guidance</b><ul>" + "".join(f"<li>{e(x)}</li>" for x in g["guidance"]) + "</ul>"
                     "<b>If this credential was ever real or shared</b><ul>" + "".join(f"<li>{e(x)}</li>" for x in g["if_exposed"]) + "</ul>")

    with st.container(key="workspace"):
        html('<div class="ss-section">2 &middot; Corrected-code workspace</div>')
        public = public_mode()
        if public:
            html('<div class="ss-note">Public demo mode: free-text editing is disabled. Use the buttons to apply the suggested '
                 'replacements or load the secure reference, then run the verification rescan. The sample files are never modified.</div>')
        else:
            html('<div class="ss-note">Edits are made to an in-memory copy. The original upload or sample file is never modified.</div>')
        b1, b2, b3, _ = st.columns([1.5, 1.1, 1.4, 1])
        b1.button("Apply suggested secure replacements", on_click=apply_suggestions, type="primary", icon=":material/auto_fix_high:")
        b2.button("Reset to original", on_click=reset_workspace, icon=":material/undo:")
        if scan.filename == DEMO_SAMPLES["vulnerable"]:
            b3.button("Load secure reference version", on_click=load_secure_reference, icon=":material/verified_user:")
        info = st.session_state.fix_info
        if info and info.get("reference"):
            st.info("Loaded the secure reference version (samples/secure_sample.py) into the workspace.")
        elif info:
            st.info(f"Applied {len(info['applied'])} automatic replacement(s). "
                    f"{len(info['manual'])} finding(s) need manual changes: "
                    + ", ".join(f"{fid} ({reason})" for fid, reason in info["manual"]) if info["manual"] else
                    f"Applied {len(info['applied'])} automatic replacement(s). No manual changes required.")
        left, right = st.columns(2)
        with left:
            st.caption("Original code (detected values masked, read-only)")
            st.code(mask_source(source, scan.findings), language=_lang(scan.filename), line_numbers=True, height=520)
        with right:
            if public:
                st.caption("Corrected code (read-only in public demo mode, detected values masked)")
                st.code(masked_preview(st.session_state.corrected_editor, scan.filename), language=_lang(scan.filename),
                        line_numbers=True, height=520)
            else:
                st.text_area("Corrected code workspace", key="corrected_editor", height=520,
                             help="Raw code stays in this local session only. Reports never include it.")
        st.button("Run verification rescan", on_click=run_rescan, type="primary", icon=":material/fact_check:")
        if st.session_state.rescan_error:
            st.error(st.session_state.rescan_error)

    comparison = st.session_state.comparison
    if comparison:
        render_verification(comparison)


def _lang(filename: str) -> str:
    from remediation import LANGUAGE_BY_EXT
    from utils import file_extension
    return LANGUAGE_BY_EXT.get(file_extension(filename), "text")


def render_verification(c: dict) -> None:
    with st.container(key="verification"):
        html('<div class="ss-section">3 &middot; Verification results</div>')
        cols = st.columns(5)
        cols[0].metric("Findings before", c["before_total"])
        cols[1].metric("Findings after", c["after_total"], delta=c["after_total"] - c["before_total"], delta_color="inverse")
        cols[2].metric("Risk score after", f"{c['after_risk_score']}/100",
                       delta=c["after_risk_score"] - c["before_risk_score"], delta_color="inverse")
        cols[3].metric("Resolved", c["resolved_count"])
        cols[4].metric("Remaining / new", f"{c['remaining_count']} / {c['new_count']}")
        progress = 0 if c["before_total"] == 0 else c["resolved_count"] / c["before_total"]
        reduction = "n/a" if c["reduction_percent"] is None else f"{c['reduction_percent']}%"
        st.progress(progress, text=f"Remediation progress: {c['resolved_count']} of {c['before_total']} original findings resolved "
                                   f"(finding reduction {reduction})")
        if c["after_total"] == 0:
            st.success(c["status"], icon=":material/check_circle:")
        else:
            st.warning(c["status"], icon=":material/warning:")

    with st.container(key="comparison"):
        html('<div class="ss-section">Before-and-after comparison</div>')
        b, a = c["before_summary"], c["after_summary"]
        rows = "".join(
            f"<tr><td>{label}</td><td>{bv}</td><td>{av}</td></tr>"
            for label, bv, av in [
                ("Total findings", b["total_findings"], a["total_findings"]),
                ("HIGH severity", b["by_severity"]["HIGH"], a["by_severity"]["HIGH"]),
                ("MEDIUM severity", b["by_severity"]["MEDIUM"], a["by_severity"]["MEDIUM"]),
                ("LOW severity", b["by_severity"]["LOW"], a["by_severity"]["LOW"]),
                ("Heuristic risk score", f"{b['risk_score']}/100", f"{a['risk_score']}/100"),
                ("Rules triggered", ", ".join(b["rules_triggered"]) or "none", ", ".join(a["rules_triggered"]) or "none"),
            ]
        )
        t1, t2 = st.columns([1, 1])
        t1.markdown(f'<table class="ss-table"><tr><th>Measure</th><th>Before</th><th>After</th></tr>{rows}</table>',
                    unsafe_allow_html=True)
        with t2:
            html('<div class="ss-remaining"><b>Remaining findings</b>' + dict_findings_table(c["remaining"]) + "</div>")
            html('<div class="ss-new"><b>Newly introduced findings</b>' + dict_findings_table(c["new"]) + "</div>")
        with st.expander(f"Resolved findings ({c['resolved_count']})"):
            html(dict_findings_table(c["resolved"]))
            st.caption("'Resolved' means the supported rules no longer detect it. It is not a guarantee that the credential is safe; "
                       f"matching method: {c['matching_method']}.")
        scan, after = st.session_state.scan, st.session_state.rescan
        before_masked = mask_source(st.session_state.source_code, scan.findings)
        after_masked = mask_source(st.session_state.rescanned_code, after.findings)
        l, r = st.columns(2)
        with l:
            st.caption("Before (detected values masked)")
            st.code(before_masked, language=_lang(scan.filename), line_numbers=True, height=360)
        with r:
            st.caption("After (detected values masked)")
            st.code(after_masked, language=_lang(scan.filename), line_numbers=True, height=360)
        with st.expander("Unified diff (masked)"):
            diff = "\n".join(difflib.unified_diff(before_masked.split("\n"), after_masked.split("\n"),
                                                  "before", "after", lineterm=""))
            st.code(diff or "No differences.", language="diff")


def page_report() -> None:
    page_header("Security Report", "Sanitized report: masked values only, no source-code lines.")
    scan = st.session_state.scan
    if scan is None:
        no_scan_state("No report available yet. Scan some code first.")
        return
    report = build_report(scan, st.session_state.comparison)
    summary = report["summary"]
    with st.container(key="report_view"):
        html(
            '<table class="ss-table">'
            f"<tr><th>File</th><td>{e(report['scan']['filename'])}</td><th>Source</th><td>{e(st.session_state.source_label)}</td></tr>"
            f"<tr><th>Scanned at</th><td>{e(report['scan']['scanned_at'])}</td><th>Report generated</th><td>{e(report['generated_at'])}</td></tr>"
            f"<tr><th>Total findings</th><td>{summary['total_findings']} (HIGH {summary['by_severity']['HIGH']}, MEDIUM {summary['by_severity']['MEDIUM']}, LOW {summary['by_severity']['LOW']})</td>"
            f"<th>Rules triggered</th><td>{e(', '.join(summary['rules_triggered']) or 'none')}</td></tr>"
            f"<tr><th>Heuristic risk score</th><td>{summary['risk_score']}/100 ({e(summary['risk_level'])})</td>"
            f"<th>Tool</th><td>SecretShield v{e(__version__)}</td></tr>"
            f"<tr><th>Mode</th><td>{e(deployment.mode_label(public_mode()))}</td><th>Processed on</th><td>"
            f"{'Streamlit Community Cloud server (synthetic samples only)' if public_mode() else 'Local SecretShield server on this computer'}"
            "</td></tr></table>"
        )
        html(f'<div class="ss-note">{e(report["disclaimer"])}</div>')
        html('<div class="ss-section">Findings</div>')
        html(findings_table(scan.findings) if scan.findings else '<div class="ss-muted">No findings for the supported rules.</div>')
        v = report["verification"]
        if v:
            reduction = "n/a" if v["reduction_percent"] is None else f"{v['reduction_percent']}%"
            html('<div class="ss-section">Verification</div>'
                 f'<table class="ss-table"><tr><th>Measure</th><th>Before</th><th>After</th></tr>'
                 f"<tr><td>Findings</td><td>{v['before_total']}</td><td>{v['after_total']}</td></tr>"
                 f"<tr><td>Heuristic risk score</td><td>{v['before_risk_score']}/100</td><td>{v['after_risk_score']}/100</td></tr>"
                 f"<tr><td>Resolved / remaining / new</td><td colspan='2'>{v['resolved_count']} / {v['remaining_count']} / {v['new_count']} (reduction {e(reduction)})</td></tr></table>")
        else:
            html('<div class="ss-muted">No verification rescan has been run yet.</div>')
        c1, c2 = st.columns(2)
        with c1:
            html('<div class="ss-section">Security controls</div><ul>' + "".join(f"<li>{e(x)}</li>" for x in report["security_controls"]) + "</ul>")
        with c2:
            html('<div class="ss-section">Limitations</div><ul>' + "".join(f"<li>{e(x)}</li>" for x in report["limitations"]) + "</ul>")

    with st.container(key="report_downloads"):
        html('<div class="ss-section">Download</div>')
        d1, d2, _ = st.columns([1.3, 1.3, 2])
        d1.download_button("Download sanitized JSON report", data=report_to_json(report),
                           file_name=safe_report_name(scan.filename, "json"), mime="application/json",
                           icon=":material/download:", on_click="ignore")
        d2.download_button("Download sanitized HTML report", data=report_to_html(report),
                           file_name=safe_report_name(scan.filename, "html"), mime="text/html",
                           icon=":material/download:", on_click="ignore")
        with st.expander("Preview sanitized JSON"):
            st.code(report_to_json(report), language="json", height=420)


def page_about() -> None:
    page_header("About & Methodology", "How SecretShield works, what it protects against and where its limits are.")
    with st.container(key="about_problem"):
        html('<div class="ss-section">Problem and scope</div>')
        st.markdown(
            "Developers sometimes write passwords, API keys and other credentials directly into source and configuration files. "
            "When the code is shared or pushed to a repository, every copy exposes those credentials. "
            "SecretShield is a small, local-first tool for students and small teams that **detects** five kinds of hardcoded "
            "credentials, **explains** the risk in plain language, helps **fix** the code and **verifies** the fix with a rescan.\n\n"
            "**Out of scope:** Git history scanning, whole-repository scanning, credential validity checks, "
            "general vulnerability scanning, authentication, databases and scanning visitors' code on a cloud server. "
            "The hosted copy is a public demo that scans only the built-in synthetic samples; scanning your own code "
            "is done by running SecretShield locally."
        )

    with st.container(key="about_methodology"):
        html('<div class="ss-section">Detection rules</div>')
        name_patterns = {rid: pat.pattern for rid, pat in rules.NAME_RULES}
        patterns = {
            "SS001": "name matches " + name_patterns["SS001"],
            "SS002": "name matches " + name_patterns["SS002"],
            "SS003": "name matches " + name_patterns["SS003"] + "  |  literal 'Bearer <token>' string",
            "SS004": rules.PRIVATE_KEY_HEADER.pattern,
            "SS005": "scheme://user:password@host for postgres, mysql, mariadb, mongodb, redis, amqp, mssql, oracle",
        }
        rows = "".join(
            f"<tr><td>{r.rule_id}</td><td>{e(r.vulnerability_type)}</td><td>{badge(r.default_severity)}</td>"
            f"<td><code>{e(patterns[r.rule_id])}</code></td><td>{e(r.cwe_reference)}</td></tr>"
            for r in rules.RULES.values()
        )
        html(f'<table class="ss-table"><tr><th>Rule</th><th>Category</th><th>Default severity</th><th>What is matched</th><th>CWE</th></tr>{rows}</table>')
        html('<div class="ss-section">Methodology</div>')
        st.markdown(
            "1. **Input validation** - extension allow-list, 1 MB limit, UTF-8 text only, binary rejected.\n"
            "2. **Regular-expression matching** - applied line by line with bounded patterns, so line numbers are exact.\n"
            "3. **Context validation** - name-based rules need a credential-like variable name *and* a literal value "
            "(quoted in code; unquoted also allowed in .env/.yaml/.txt). Names describing metadata "
            "(e.g. `PASSWORD_MIN_LENGTH`, `API_KEY_HEADER`, `DB_PASSWORD_FILE`) are skipped.\n"
            "4. **False-positive filtering** - empty values, `None`/`null`, environment lookups, `${VAR}`, `{{ var }}`, "
            "`<YOUR_API_KEY>`, `****` and `your-...-here` placeholders are ignored. Well-known defaults such as `changeme` are "
            "still reported, with LOW confidence, because default credentials are a real risk.\n"
            "5. **Confidence** - LOW for example/default/very short values; HIGH for values of 8+ characters with Shannon entropy "
            "H = -sum p(x) log2 p(x) of at least 3.0 bits per character; otherwise MEDIUM. Matches in comments drop one level. "
            "Entropy never decides on its own whether something is a secret.\n"
            "6. **Severity** - the rule's default impact (HIGH for passwords, API keys, private keys and remote database URIs; "
            "MEDIUM for tokens and local-host database URIs; LOW for a private-key marker without key material).\n"
            "7. **Deduplication** - one finding per credential occurrence; the most specific rule wins on overlapping matches.\n"
            "8. **Masking** - every value is replaced by a fixed `********` mask before it is shown or exported."
        )
        weights = ", ".join(f"{k} = {v}" for k, v in SEVERITY_WEIGHTS.items())
        html(f'<div class="ss-note"><b>Heuristic risk score:</b> {e(RISK_SCORE_FORMULA)} (weights: {e(weights)}). '
             '0 means no supported rule matched. It is a SecretShield indicator, not a CVSS or certified rating.</div>')

    with st.container(key="about_controls"):
        html('<div class="ss-section">Security controls built into SecretShield</div>')
        html("<ul>" + "".join(f"<li>{e(x)}</li>" for x in SECURITY_CONTROLS)
             + "<li>Local mode: start the app with --server.address 127.0.0.1; full paste and upload features are only offered to "
               "loopback (127.0.0.1 / ::1) clients, and usage telemetry is disabled (.streamlit/config.toml).</li>"
               "<li>Public demo mode (hosted, or any non-loopback client): no paste box, no upload and no free-text editor; the "
               "scan re-reads the bundled synthetic sample on the server and the rescan accepts only the built-in corrected versions.</li>"
               "<li>Uploads are validated server-side; Streamlit's own upload cap is 2 MB as a second layer.</li></ul>")
        html('<div class="ss-section">Processing location</div>')
        html(f'<div class="ss-note"><b>{e(deployment.mode_label(public_mode()))} (this session).</b><br>'
             f'<b>Local:</b> {e(deployment.LOCAL_PRIVACY)}<br><b>Hosted:</b> {e(deployment.PUBLIC_PRIVACY)}</div>')
        html('<div class="ss-section">Ethical boundaries</div>')
        st.markdown("All demonstration data is synthetic and non-functional. SecretShield scans only files the user explicitly "
                    "provides (in public demo mode, only its own bundled synthetic samples), never scans external websites, "
                    "repositories or system credential stores, and makes no network requests.")

    with st.container(key="about_comparison"):
        html('<div class="ss-section">Existing tools and differentiation</div>')
        st.markdown(
            "[Gitleaks](https://github.com/gitleaks/gitleaks) and [detect-secrets](https://github.com/Yelp/detect-secrets) are mature, "
            "widely used open-source secret scanners. SecretShield does **not** aim to out-detect them. Its intended contribution is a "
            "beginner-oriented workflow: plain-language risk explanations, guided replacements, an editable workspace, a verification "
            "rescan with before/after comparison and a sanitized report, all in one local interface."
        )
        if COMPARISON_FILE.exists():
            data = json.loads(COMPARISON_FILE.read_text(encoding="utf-8"))
            experiments = [(key, label, data[key]) for key, label in (
                ("experiment_a", "A - all synthetic samples as written"),
                ("experiment_b", "B - vulnerable sample with randomised values"),
            ) if key in data]
            rows = "".join(
                f"<tr><td>{e(label)}</td><td>{e(t['tool'])}</td><td>{e(t.get('version', '-'))}</td><td>{e(t['status'])}</td>"
                f"<td>{e(t.get('tp', '-'))}</td><td>{e(t.get('fp', '-'))}</td><td>{e(t.get('fn', '-'))}</td>"
                f"<td>{e(t.get('precision', '-'))}</td><td>{e(t.get('recall', '-'))}</td></tr>"
                for _, label, exp in experiments for t in exp.get("tools", [])
            )
            html('<div class="ss-muted">Measured on the synthetic dataset (line-level matching, all categories). '
                 f'Source: evidence/comparison/comparison_results.json, generated {e(data.get("generated_at", ""))}.</div>'
                 f'<table class="ss-table"><tr><th>Experiment</th><th>Tool</th><th>Version</th><th>Status</th><th>TP</th><th>FP</th>'
                 f'<th>FN</th><th>Precision</th><th>Recall</th></tr>{rows}</table>'
                 '<div class="ss-warn">Small synthetic dataset written for SecretShield\'s own rules - these numbers are not '
                 'evidence of real-world accuracy and are biased in SecretShield\'s favour. In experiment A the values contain '
                 'words such as "demo" and "fake"; when they were replaced with random strings (experiment B), Gitleaks recall '
                 'rose sharply, showing that its low score in A mainly reflects the test data.</div>')
        else:
            html('<div class="ss-muted">The comparative experiment has not been run yet (scripts/compare_tools.py).</div>')
        feature_rows = [
            ("Graphical interface for beginners", "Yes (Streamlit)", "CLI-focused", "CLI-focused"),
            ("Plain-language risk explanation per finding", "Yes", "Rule description", "Plugin/type name"),
            ("Guided replacement + editable workspace", "Yes (simple cases)", "No", "No"),
            ("Verification rescan with before/after view", "Yes", "Re-run manually", "Re-run / baseline audit"),
            ("Git history scanning", "No", "Yes", "No (scans files)"),
            ("Mature rule set / plugins", "5 rules", "Large rule set", "Many plugins"),
        ]
        rows = "".join(f"<tr><td>{e(a)}</td><td>{e(b)}</td><td>{e(c)}</td><td>{e(d)}</td></tr>" for a, b, c, d in feature_rows)
        html(f'<table class="ss-table"><tr><th>Capability</th><th>SecretShield</th><th>Gitleaks</th><th>detect-secrets</th></tr>{rows}</table>'
             '<div class="ss-muted">Feature notes for existing tools are based on their official documentation (see docs/REFERENCES.md).</div>')

    with st.container(key="about_limits"):
        html('<div class="ss-section">Known limitations</div>')
        html("<ul>" + "".join(f"<li>{e(x)}</li>" for x in LIMITATIONS) + "</ul>")
        html('<div class="ss-section">Course relevance</div>')
        st.markdown("CSSF4017P Track D - Application Security (Unit IV, CO4): secure coding (CWE-798 hardcoded credentials), "
                    "secrets management, input validation, output encoding, least privilege, threat modelling and security testing.")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    init_state()
    load_css()
    render_sidebar()
    {
        "Overview": page_overview,
        "Scan Source Code": page_scan,
        "Findings": page_findings,
        "Remediation & Verification": page_remediation,
        "Security Report": page_report,
        "About & Methodology": page_about,
    }[st.session_state.nav]()


main()
