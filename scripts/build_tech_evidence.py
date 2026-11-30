"""Render technical evidence pages from real files and recorded logs, then
capture them with Playwright.

    python scripts/build_tech_evidence.py

These are rendered documents, not IDE or terminal screenshots. Every page
names the file or recorded command output it was generated from, with the
file's SHA-256 and modification time. Missing inputs are shown as missing.

Output: evidence/technical/html/TECH_*.html, evidence/technical/TECH_*.png,
        evidence/technical/technical_manifest.json
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
OUT = EVIDENCE / "technical"
HTML_DIR = OUT / "html"
BANNER = "Technical Evidence \u2014 Rendered Source Excerpts and Recorded Execution Logs"
EXCLUDED_DIRS = {".venv", "venv", "tools", ".git", "__pycache__", ".pytest_cache", "html", "node_modules"}

CSS = """
* { box-sizing: border-box; }
body { margin: 0; background: #f1f5f9; color: #0f172a; font: 15px/1.5 "Segoe UI", Arial, sans-serif; }
.wrap { max-width: 1240px; margin: 0 auto; padding: 22px 28px 30px; }
.banner { background: #0b1220; color: #e2e8f0; padding: 12px 18px; border-radius: 10px; font-size: 13px; letter-spacing: .02em; }
.banner b { color: #5eead4; }
h1 { font-size: 24px; margin: 18px 0 4px; }
.desc { color: #475569; margin: 0 0 14px; }
h2 { font-size: 17px; margin: 22px 0 8px; }
.src { font-size: 12.5px; color: #475569; background: #e2e8f0; border-radius: 6px; padding: 6px 10px; margin-bottom: 6px; font-family: Consolas, monospace; }
.missing { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; padding: 10px 14px; border-radius: 8px; }
pre { margin: 0; background: #0f172a; color: #e2e8f0; border-radius: 8px; padding: 12px 0; overflow: hidden; font: 13px/1.5 Consolas, "Cascadia Mono", monospace; white-space: pre-wrap; word-break: break-word; }
pre .ln { display: inline-block; width: 52px; padding-right: 12px; text-align: right; color: #64748b; user-select: none; }
pre .row { display: block; padding: 0 14px 0 0; }
pre.log .row { padding-left: 14px; }
table { border-collapse: collapse; width: 100%; background: #fff; font-size: 13.5px; margin: 6px 0 10px; }
th, td { border: 1px solid #cbd5e1; padding: 6px 9px; text-align: left; vertical-align: top; }
th { background: #e2e8f0; }
code { background: #e2e8f0; padding: 1px 5px; border-radius: 4px; font: 12.5px Consolas, monospace; }
.md p, .md li { max-width: 1180px; }
.svg { background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px; }
.svg svg { width: 100%; height: auto; }
.foot { margin-top: 18px; font-size: 12px; color: #64748b; }
"""


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def meta(path: Path) -> str:
    data = path.read_bytes()
    modified = datetime.fromtimestamp(path.stat().st_mtime).astimezone().isoformat(timespec="seconds")
    return f"{rel(path)} | {len(data):,} bytes | modified {modified} | sha256 {hashlib.sha256(data).hexdigest()[:16]}..."


def missing(path: Path, what: str = "file") -> str:
    return f'<div class="missing">NOT AVAILABLE: {escape(what)} <code>{escape(rel(path))}</code> was not found when this page was generated.</div>'


def find_line(lines: list[str], pattern: str, start: int = 0) -> int | None:
    regex = re.compile(pattern)
    for index in range(start, len(lines)):
        if regex.search(lines[index]):
            return index
    return None


def code(path: Path, start: str | None = None, end: str | None = None, label: str | None = None) -> str:
    """Excerpt of `path` from the first line matching `start` up to (not including) the next line matching `end`."""
    if not path.exists():
        return missing(path)
    lines = path.read_text(encoding="utf-8").splitlines()
    first = find_line(lines, start) if start else 0
    if first is None:
        return f'<div class="missing">Excerpt marker {escape(start)!s} not found in {escape(rel(path))}.</div>'
    last = find_line(lines, end, first + 1) if end else len(lines)
    last = len(lines) if last is None else last
    while last > first + 1 and not lines[last - 1].strip():
        last -= 1
    rows = "".join(f'<span class="row"><span class="ln">{n}</span>{escape(lines[n - 1])}</span>' for n in range(first + 1, last + 1))
    title = f"{label} - " if label else ""
    return f'<div class="src">{escape(title)}{escape(meta(path))} | lines {first + 1}-{last}</div><pre>{rows}</pre>'


def log(path: Path, max_lines: int | None = None, skip_blank_runs: bool = True) -> str:
    if not path.exists():
        return missing(path, "recorded output")
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    note = ""
    if max_lines and len(lines) > max_lines:
        note = f'<div class="src">Showing the first {max_lines} of {len(lines)} lines; the complete file is in the evidence folder.</div>'
        lines = lines[:max_lines]
    if skip_blank_runs:
        lines = [l for i, l in enumerate(lines) if l.strip() or (i and lines[i - 1].strip())]
    rows = "".join(f'<span class="row">{escape(l) or "&nbsp;"}</span>' for l in lines)
    return f'<div class="src">{escape(meta(path))}</div>{note}<pre class="log">{rows}</pre>'


def inline_md(text: str) -> str:
    text = escape(text)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    return text


def markdown(path: Path, section: str | None = None, stop_level: int = 2) -> str:
    """Minimal Markdown renderer (headings, tables, bullets, quotes, paragraphs) for recorded result files."""
    if not path.exists():
        return missing(path)
    lines = path.read_text(encoding="utf-8").splitlines()
    if section:
        first = find_line(lines, rf"^#+ {re.escape(section)}")
        if first is None:
            return f'<div class="missing">Section "{escape(section)}" not found in {escape(rel(path))}.</div>'
        last = find_line(lines, rf"^#{{1,{stop_level}}} ", first + 1)
        lines = lines[first:last]
    out, table, bullets = [], [], []

    def flush():
        if table:
            rows = [r for r in table if not re.fullmatch(r"\|?[\s:|-]+\|?", r)]
            cells = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows]
            head = "".join(f"<th>{inline_md(c)}</th>" for c in cells[0])
            body = "".join("<tr>" + "".join(f"<td>{inline_md(c)}</td>" for c in r) + "</tr>" for r in cells[1:])
            out.append(f"<table><tr>{head}</tr>{body}</table>")
            table.clear()
        if bullets:
            out.append("<ul>" + "".join(f"<li>{inline_md(b)}</li>" for b in bullets) + "</ul>")
            bullets.clear()

    for line in lines:
        if line.startswith("|"):
            if bullets:
                flush()
            table.append(line)
            continue
        if re.match(r"^\s*[-*] ", line):
            if table:
                flush()
            bullets.append(re.sub(r"^\s*[-*] ", "", line))
            continue
        flush()
        heading = re.match(r"^(#+) (.*)", line)
        if heading:
            level = min(len(heading.group(1)) + 1, 4)
            out.append(f"<h{level}>{inline_md(heading.group(2))}</h{level}>")
        elif line.startswith("> "):
            out.append(f'<p class="desc"><i>{inline_md(line[2:])}</i></p>')
        elif line.strip():
            out.append(f"<p>{inline_md(line)}</p>")
    flush()
    return f'<div class="src">{escape(meta(path))}</div><div class="md">{"".join(out)}</div>'


def svg(path: Path) -> str:
    if not path.exists():
        return missing(path, "diagram")
    return f'<div class="src">{escape(meta(path))}</div><div class="svg">{path.read_text(encoding="utf-8")}</div>'


def table_html(headers: list[str], rows: list[list]) -> str:
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def project_tree() -> str:
    rows = []
    for path in sorted(ROOT.rglob("*")):
        parts = path.relative_to(ROOT).parts
        if any(p in EXCLUDED_DIRS for p in parts) or not path.is_file():
            continue
        if parts[0] == "evidence" and len(parts) > 2:
            continue
        lines = ""
        if path.suffix in {".py", ".md", ".json", ".css", ".toml", ".txt", ".ini", ".env", ".svg", ".html"} and path.stat().st_size < 2_000_000:
            lines = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
        rows.append([rel(path), f"{path.stat().st_size:,}", lines])
    evidence_dirs = sorted(p for p in EVIDENCE.iterdir() if p.is_dir())
    counts = [[rel(d) + "/", sum(1 for f in d.rglob("*") if f.is_file())] for d in evidence_dirs]
    note = ('<div class="src">Generated by walking the project directory at page-generation time. '
            'Excluded: .venv/, tools/ (downloaded Gitleaks binary), caches. Evidence sub-folders are summarised by file count.</div>')
    return (note + table_html(["Path", "Bytes", "Lines"], rows)
            + "<h2>Evidence folders</h2>" + table_html(["Folder", "Files"], counts))


def dataset_overview() -> str:
    truth_path = ROOT / "samples" / "ground_truth.json"
    if not truth_path.exists():
        return missing(truth_path)
    truth = json.loads(truth_path.read_text(encoding="utf-8"))
    rows = []
    for name, labels in truth["samples"].items():
        sample = ROOT / "samples" / name
        rows.append([name, len(sample.read_text(encoding="utf-8").splitlines()), len(labels["expected"]),
                     ", ".join(str(e["line"]) for e in labels["expected"]) or "-", len(labels.get("negatives", []))])
    status = truth.get("_meta", {}).get("status", "unknown")
    return (f'<div class="src">{escape(meta(truth_path))}</div>'
            f"<p>Ground-truth status: <b>{escape(status)}</b>. Every credential in these files is synthetic and non-functional.</p>"
            + table_html(["Sample", "Lines", "Expected secrets", "Secret lines", "Labelled benign lines"], rows))


def module_table() -> str:
    modules = [
        ("app.py", "Streamlit user interface: six pages, session state, escaped rendering, downloads, public demo mode"),
        ("deployment.py", "Local vs public demo mode detection (env flag, Community Cloud, non-loopback client) and privacy text"),
        ("cli.py", "Command-line interface: scan a file, text or JSON output, exit codes 0/1/2"),
        ("scanner.py", "Detection engine: line-by-line rules, confidence, de-duplication, risk score, masking of code views"),
        ("rules.py", "Rule metadata SS001-SS005 and the regular expressions / filters they use"),
        ("models.py", "Rule, Finding and ScanResult data classes; exports exclude the raw value"),
        ("utils.py", "Input validation (extension, size, binary, UTF-8), filename sanitising, masking, entropy"),
        ("remediation.py", "Guidance, secure examples, line-level fix preview, apply_fixes, before/after comparison"),
        ("reporting.py", "Sanitized JSON and escaped, script-free HTML reports"),
    ]
    rows = [[name, len((ROOT / name).read_text(encoding="utf-8").splitlines()), purpose] for name, purpose in modules]
    return table_html(["Module", "Lines", "Responsibility"], rows)


def pages() -> list[dict]:
    logs, tr, sc = EVIDENCE / "logs", EVIDENCE / "test_results", EVIDENCE / "scan_results"
    return [
        {"id": "TECH_01", "slug": "environment_setup", "title": "Environment setup", "report": "5. Implementation",
         "desc": "Recorded output of the initial environment setup and the dependency versions captured by run_all_checks.py.",
         "sections": [("Step 1 environment setup output (recorded)", log(logs / "01_environment_setup_output.txt")),
                      ("Dependency versions (recorded by scripts/run_all_checks.py)", log(logs / "dependency_versions.txt"))]},
        {"id": "TECH_02", "slug": "project_structure", "title": "Project structure", "report": "5. Implementation",
         "desc": "Files that make up the SecretShield prototype.", "sections": [("Project files", project_tree())]},
        {"id": "TECH_03", "slug": "detection_rules", "title": "Detection rules (rules.py)", "report": "4. Design and Methodology",
         "desc": "Rule metadata and the bounded regular expressions used for the five CWE-798 categories.",
         "sections": [("Rule metadata (first rules)", code(ROOT / "rules.py", r"^RULES:", r'^    "SS003"')),
                      ("Assignment patterns", code(ROOT / "rules.py", r"^_NAME =", r"^FORMATS_WITH_BARE_VALUES")),
                      ("Name rules and value-shape rules", code(ROOT / "rules.py", r"^NAME_RULES", r"^LOCAL_HOSTS"))]},
        {"id": "TECH_04", "slug": "scanner_implementation", "title": "Scanner implementation (scanner.py)", "report": "5. Implementation",
         "desc": "Public scan_text() entry point: validation, per-line rule matching, de-duplication and Finding creation.",
         "sections": [("scan_text()", code(ROOT / "scanner.py", r"^def scan_text", r"^def scan_file")),
                      ("Risk score", code(ROOT / "scanner.py", r"^def calculate_risk_score", r"^def generate_summary"))]},
        {"id": "TECH_05", "slug": "context_validation", "title": "Context validation and false-positive filtering", "report": "4. Design and Methodology",
         "desc": "Placeholder / environment-reference filters, confidence scoring and overlap de-duplication.",
         "sections": [("Ignored values (rules.py)", code(ROOT / "rules.py", r"^NULL_LIKE", r"^def match_name_rule")),
                      ("Confidence (scanner.py)", code(ROOT / "scanner.py", r"^def _confidence", r"^def _is_comment")),
                      ("De-duplication (scanner.py)", code(ROOT / "scanner.py", r"^def _deduplicate", r"^def _split_lines"))]},
        {"id": "TECH_06", "slug": "secret_masking", "title": "Secret masking", "report": "7. Security Analysis",
         "desc": "Fixed-length masking, export fields that exclude the raw span, masking of code views, and the test that checks it.",
         "sections": [("mask_secret() (utils.py)", code(ROOT / "utils.py", r"^def mask_secret", r"^def shannon_entropy")),
                      ("Finding export fields (models.py)", code(ROOT / "models.py", r"^class Finding", r"^@dataclass")),
                      ("mask_source() (scanner.py)", code(ROOT / "scanner.py", r"^def mask_source")),
                      ("Security test (tests/test_security.py)", code(ROOT / "tests" / "test_security.py", r"^def test_findings_never_contain_raw_secrets", r"^def test_error_messages"))]},
        {"id": "TECH_07", "slug": "input_security_controls", "title": "Input security controls", "report": "7. Security Analysis",
         "desc": "Size limit before reading, binary detection, strict UTF-8 decoding, server configuration and the public demo mode gate.",
         "sections": [("Limits (utils.py)", code(ROOT / "utils.py", r"^MAX_INPUT_BYTES", r"^class ScanError")),
                      ("Validation functions (utils.py)", code(ROOT / "utils.py", r"^def check_size", r"^def mask_secret")),
                      ("Server configuration (.streamlit/config.toml)", code(ROOT / ".streamlit" / "config.toml")),
                      ("Deployment mode detection (deployment.py)", code(ROOT / "deployment.py", r"^def public_demo_requested", r"^def mode_label")),
                      ("Public-mode scan and rescan gates (app.py)", code(ROOT / "app.py", r"^def run_public_scan", r"^def quick_demo"))]},
        {"id": "TECH_08", "slug": "remediation_engine", "title": "Remediation engine (remediation.py)", "report": "5. Implementation",
         "desc": "Line-level secure replacement preview and application of fixes to an in-memory copy.",
         "sections": [("suggest_fix()", code(ROOT / "remediation.py", r"^def suggest_fix", r"^def _import_position")),
                      ("apply_fixes()", code(ROOT / "remediation.py", r"^def apply_fixes", r"^def compare_scans"))]},
        {"id": "TECH_09", "slug": "verification_engine", "title": "Verification engine", "report": "6. Testing and Results",
         "desc": "Before/after comparison of the original and rescanned code, and the measured result on the vulnerable sample.",
         "sections": [("compare_scans() (remediation.py)", code(ROOT / "remediation.py", r"^def compare_scans")),
                      ("Measured before/after result", markdown(tr / "evaluation_results.md", "Before and after remediation"))]},
        {"id": "TECH_10", "slug": "synthetic_dataset", "title": "Synthetic dataset", "report": "6. Testing and Results",
         "desc": "Synthetic samples and provisional ground-truth labels. All credentials are fake.",
         "sections": [("Samples and labels", dataset_overview()),
                      ("samples/vulnerable_sample.py (synthetic, non-functional values)", code(ROOT / "samples" / "vulnerable_sample.py"))]},
        {"id": "TECH_11", "slug": "cli_vulnerable_scan", "title": "CLI scan of the vulnerable sample", "report": "6. Testing and Results",
         "desc": "Recorded output of `python cli.py scan samples/vulnerable_sample.py` (values masked).",
         "sections": [("Recorded CLI output", log(sc / "cli_vulnerable_sample_py.txt"))]},
        {"id": "TECH_12", "slug": "cli_secure_scan", "title": "CLI scan of the secure sample", "report": "6. Testing and Results",
         "desc": "Recorded output of `python cli.py scan samples/secure_sample.py`.",
         "sections": [("Recorded CLI output", log(sc / "cli_secure_sample_py.txt")),
                      ("Recorded CLI output - false-positive sample", log(sc / "cli_false_positive_sample_py.txt"))]},
        {"id": "TECH_13", "slug": "pytest_results", "title": "pytest results", "report": "6. Testing and Results",
         "desc": "Recorded output of `python -m pytest -v` (latest run by run_all_checks.py).",
         "sections": [("Recorded pytest output", log(tr / "pytest_latest.txt"))]},
        {"id": "TECH_14", "slug": "security_test_results", "title": "Security test results", "report": "7. Security Analysis",
         "desc": "Recorded output of `python -m pytest tests/test_security.py -v`.",
         "sections": [("Recorded security test output", log(tr / "pytest_security_latest.txt"))]},
        {"id": "TECH_15", "slug": "browser_test_results", "title": "Browser test results (Playwright)", "report": "6. Testing and Results",
         "desc": "25-step end-to-end journey against the real application on 127.0.0.1.",
         "sections": [("Recorded browser test results", markdown(EVIDENCE / "browser_tests" / "browser_test_results.md"))]},
        {"id": "TECH_16", "slug": "evaluation_metrics", "title": "Evaluation metrics", "report": "6. Testing and Results",
         "desc": "Precision, recall and before/after results calculated by scripts/evaluate.py from actual scans.",
         "sections": [("Recorded evaluation results", markdown(tr / "evaluation_results.md"))]},
        {"id": "TECH_17", "slug": "existing_tool_comparison", "title": "Existing-tool comparison", "report": "3. Background",
         "desc": "Gitleaks and detect-secrets executed on the same synthetic files (scripts/compare_tools.py).",
         "sections": [("Recorded comparison results", markdown(EVIDENCE / "comparison" / "comparison_results.md", stop_level=1))]},
        {"id": "TECH_18", "slug": "architecture_diagram", "title": "Architecture", "report": "4. Design and Methodology",
         "desc": "Component diagram generated by scripts/build_diagrams.py and the module responsibilities.",
         "sections": [("Architecture diagram", svg(EVIDENCE / "diagrams" / "architecture.svg")), ("Modules", module_table())]},
        {"id": "TECH_19", "slug": "threat_model", "title": "Threat model", "report": "7. Security Analysis",
         "desc": "Data flow, trust boundaries and the STRIDE-based risk table from docs/THREAT_MODEL.md.",
         "sections": [("Data-flow and trust-boundary diagram", svg(EVIDENCE / "diagrams" / "threat_model_dataflow.svg")),
                      ("Risk table", markdown(ROOT / "docs" / "THREAT_MODEL.md", "Risk table"))]},
        {"id": "TECH_20", "slug": "sanitized_json_report", "title": "Sanitized JSON report", "report": "6. Testing and Results",
         "desc": "Report downloaded from the running application by the screenshot automation; values are masked.",
         "sections": [("Downloaded report (excerpt)", log(EVIDENCE / "reports" / "secretshield_report_vulnerable_sample_py.json", max_lines=140, skip_blank_runs=False))]},
        {"id": "TECH_21", "slug": "debugging_browser_test_fix", "title": "Debugging record: browser test locator failure", "report": "5. Implementation",
         "desc": "Genuine failure from the first browser test run (strict-mode locator violations in the test script) and the fix.",
         "sections": [("First run (failed steps preserved)", markdown(EVIDENCE / "browser_tests" / "browser_test_results_run01_failed.md")),
                      ("Fix: exact text-box locator (scripts/browser_helpers.py)", code(ROOT / "scripts" / "browser_helpers.py", r"^def textbox", r"^def metric_value"))]},
    ]


def render(page: dict, generated: str) -> str:
    body = "".join(f"<h2>{escape(title)}</h2>{content}" for title, content in page["sections"])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{escape(page['id'])} - {escape(page['title'])}</title><style>{CSS}</style></head>
<body><div class="wrap">
<div class="banner"><b>{escape(BANNER)}</b><br>SecretShield v1.0.0 | {escape(page['id'])} | generated {escape(generated)} by scripts/build_tech_evidence.py</div>
<h1>{escape(page['id'])} - {escape(page['title'])}</h1><p class="desc">{inline_md(page['desc'])}</p>
{body}
<div class="foot">This is a rendered technical evidence page produced from the files and recorded outputs named above. It is not an IDE or terminal screenshot.</div>
</div></body></html>
"""


def main() -> int:
    from playwright.sync_api import sync_playwright

    HTML_DIR.mkdir(parents=True, exist_ok=True)
    generated = datetime.now().astimezone().isoformat(timespec="seconds")
    manifest = []
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 900}, device_scale_factor=1, java_script_enabled=False)
        tab = context.new_page()
        for page in pages():
            html_path = HTML_DIR / f"{page['id']}_{page['slug']}.html"
            png_path = OUT / f"{page['id']}_{page['slug']}.png"
            html_path.write_text(render(page, generated), encoding="utf-8")
            tab.goto(html_path.as_uri())
            tab.screenshot(path=str(png_path), full_page=True)
            data = png_path.read_bytes()
            manifest.append({
                "id": page["id"], "file": rel(png_path), "html": rel(html_path), "caption": f"{page['title']}: {page['desc']}",
                "report_section": page["report"], "captured_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                "bytes": len(data), "width": int.from_bytes(data[16:20], "big"), "height": int.from_bytes(data[20:24], "big"),
                "sha256": hashlib.sha256(data).hexdigest(), "contains_missing_input": "NOT AVAILABLE" in html_path.read_text(encoding="utf-8"),
                "type": "Rendered technical evidence (generated HTML from real files and recorded logs)",
            })
            print(f"captured {png_path.name} ({len(data):,} bytes){' - has missing input' if manifest[-1]['contains_missing_input'] else ''}")
        browser.close()
    (OUT / "technical_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    missing_inputs = [m["id"] for m in manifest if m["contains_missing_input"]]
    print(f"{len(manifest)} technical evidence images; pages with missing inputs: {', '.join(missing_inputs) or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
