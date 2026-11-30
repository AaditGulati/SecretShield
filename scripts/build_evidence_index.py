"""Validate evidence files and build the evidence index and gallery.

    python scripts/build_evidence_index.py

Checks every screenshot listed in the manifests (exists, non-empty, valid PNG
signature, dimensions, SHA-256 unchanged) and flags byte-identical
duplicates. Writes evidence/EVIDENCE_INDEX.md, evidence/gallery.html and
evidence/contact_sheet_screenshots.png.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

SCREENSHOT_LIMITATIONS = {
    "SS_03": "Shows the synthetic vulnerable source in the editor (fake values only).",
    "SS_14": "The editable workspace intentionally shows the user's own (synthetic) code unmasked; the left panel is masked.",
    "SS_20": "The previous scan result remains visible below the validation message (actual application behaviour).",
    "SS_21": "The previous scan result remains visible below the validation message (actual application behaviour).",
    "SS_22": "The previous scan result remains visible below the validation message (actual application behaviour).",
    "SS_27": "Comparison numbers come from a small synthetic dataset and are biased in SecretShield's favour.",
}

DEPLOYMENT_SETS = [
    ("local_precheck", "Deployment pre-check screenshot", "python scripts/deployment_test.py --local",
     "Local server started with SECRETSHIELD_PUBLIC_DEMO=1 on 127.0.0.1; not the hosted copy."),
    ("live", "Live deployment screenshot", "python scripts/deployment_test.py --url <public URL>",
     "Captured from the public Streamlit Community Cloud URL; the hosted app may sleep when idle."),
]

OTHER_EVIDENCE = [
    ("logs/01_environment_setup_output.txt", "Step 1 environment setup output (Python version, venv, folders)", "Environment setup", "5. Implementation"),
    ("logs/02_install_dependencies.txt", "pip install -r requirements-dev.txt output", "pip install", "5. Implementation"),
    ("logs/03_install_chromium.txt", "python -m playwright install chromium output", "playwright install", "5. Implementation"),
    ("logs/dependency_versions.txt", "Python, platform and pip freeze recorded by run_all_checks.py", "scripts/run_all_checks.py", "5. Implementation"),
    ("test_results/pytest_run01_initial.txt", "First full pytest run", "python -m pytest -v", "6. Testing and Results"),
    ("test_results/pytest_latest.txt", "Latest full pytest run", "python -m pytest -v", "6. Testing and Results"),
    ("test_results/pytest_security_latest.txt", "Latest security test run", "python -m pytest tests/test_security.py -v", "7. Security Analysis"),
    ("test_results/evaluation_results.md", "Precision/recall/F1 and before/after metrics", "python scripts/evaluate.py", "6. Testing and Results"),
    ("test_results/evaluation_results.json", "Machine-readable evaluation results", "python scripts/evaluate.py", "6. Testing and Results"),
    ("test_results/run_all_checks_summary.md", "Final verification summary", "python scripts/run_all_checks.py", "6. Testing and Results"),
    ("browser_tests/browser_test_results.md", "Latest 25-step Playwright journey", "python scripts/browser_test.py", "6. Testing and Results"),
    ("browser_tests/browser_test_results.json", "Machine-readable browser test results", "python scripts/browser_test.py", "6. Testing and Results"),
    ("browser_tests/browser_test_results_run01_failed.md", "First browser run: genuine test-script locator failures (20/25)", "python scripts/browser_test.py", "5. Implementation"),
    ("comparison/comparison_results.md", "Gitleaks / detect-secrets / SecretShield comparison (experiments A and B)", "python scripts/compare_tools.py", "3. Background"),
    ("comparison/comparison_results.json", "Machine-readable comparison results", "python scripts/compare_tools.py", "3. Background"),
    ("reports/secretshield_report_vulnerable_sample_py.json", "Sanitized JSON report downloaded from the running app", "capture_screenshots.py download", "6. Testing and Results"),
    ("reports/secretshield_report_vulnerable_sample_py.html", "Sanitized HTML report downloaded from the running app", "capture_screenshots.py download", "6. Testing and Results"),
    ("diagrams/architecture.svg", "Architecture diagram", "python scripts/build_diagrams.py", "4. Design and Methodology"),
    ("diagrams/threat_model_dataflow.svg", "Data-flow / trust-boundary diagram", "python scripts/build_diagrams.py", "7. Security Analysis"),
]


def mtime(path: Path) -> str:
    return datetime.fromtimestamp(path.stat().st_mtime).astimezone().isoformat(timespec="seconds")


def validate(entry: dict) -> tuple[str, str]:
    path = ROOT / entry["file"]
    if not path.exists():
        return "MISSING", "file not found"
    data = path.read_bytes()
    if not data:
        return "INVALID", "empty file"
    if not data.startswith(PNG_SIGNATURE):
        return "INVALID", "not a PNG file"
    width, height = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
    if width < 100 or height < 100:
        return "INVALID", f"unexpected dimensions {width}x{height}"
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        return "CHANGED", "file differs from the manifest (re-run the capture script)"
    return "Captured and verified", f"{width}x{height}, {len(data):,} bytes"


def load(path: Path) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def contact_sheet(screens: list[dict]) -> Path | None:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    cards = "".join(
        f'<figure><img src="{escape(Path(s["file"]).relative_to("evidence").as_posix())}"><figcaption><b>{escape(s["id"])}</b> '
        f'{escape(s["caption"])}</figcaption></figure>' for s in screens if (ROOT / s["file"]).exists())
    page = (f'<!DOCTYPE html><html><head><meta charset="utf-8"><style>body{{margin:0;padding:18px;background:#0b1220;color:#e2e8f0;'
            f'font:13px "Segoe UI",Arial}}h1{{font-size:20px;margin:0 0 12px}}.g{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}}'
            f'figure{{margin:0;background:#121b2d;border:1px solid #1e293b;border-radius:8px;overflow:hidden}}'
            f'img{{width:100%;height:210px;object-fit:cover;object-position:top;display:block}}figcaption{{padding:6px 8px;color:#94a3b8;height:52px;overflow:hidden}}'
            f'b{{color:#5eead4}}</style></head><body><h1>SecretShield - application screenshot contact sheet ({len(screens)} live screenshots)</h1>'
            f'<div class="g">{cards}</div></body></html>')
    sheet_html = EVIDENCE / "contact_sheet_screenshots.html"
    sheet_html.write_text(page, encoding="utf-8")
    out = EVIDENCE / "contact_sheet_screenshots.png"
    with sync_playwright() as p:
        browser = p.chromium.launch()
        tab = browser.new_page(viewport={"width": 1600, "height": 900}, device_scale_factor=1)
        tab.goto(sheet_html.as_uri())
        tab.wait_for_load_state("load")
        tab.screenshot(path=str(out), full_page=True)
        browser.close()
    sheet_html.unlink()
    return out


def main() -> int:
    screens = load(EVIDENCE / "screenshots" / "screenshots_manifest.json")
    tech = load(EVIDENCE / "technical" / "technical_manifest.json")
    images = [dict(s, group="Application screenshot", command="python scripts/capture_screenshots.py",
                   limitation=SCREENSHOT_LIMITATIONS.get(s["id"], "-")) for s in screens]
    images += [dict(t, group="Technical evidence", feature=t["caption"].split(":")[0], command="python scripts/build_tech_evidence.py",
                    limitation="Rendered from real files/logs; not an IDE or terminal screenshot."
                    + (" Page reports a missing input." if t.get("contains_missing_input") else "")) for t in tech]
    deployment_groups = []
    for folder, group, command, limitation in DEPLOYMENT_SETS:
        shots = load(EVIDENCE / "deployment" / folder / "screenshots" / "deployment_screenshots_manifest.json")
        deployment_groups.append((group, len(shots)))
        images += [dict(s, group=group, feature="Public demo mode", command=command, report_section="8. Deployment",
                        limitation=limitation) for s in shots]
    problems = []
    for image in images:
        image["status"], image["check"] = validate(image)
        if image["status"] != "Captured and verified":
            problems.append(f"{image['id']}: {image['status']} ({image['check']})")
    by_hash = defaultdict(list)
    for image in images:
        by_hash[image["sha256"]].append(image["id"])
    duplicates = [ids for ids in by_hash.values() if len(ids) > 1]

    generated = datetime.now().astimezone().isoformat(timespec="seconds")
    verified = sum(1 for i in images if i["status"] == "Captured and verified")
    lines = [
        "# SecretShield Evidence Index", "",
        f"Generated: {generated} by `python scripts/build_evidence_index.py`", "",
        "All application screenshots were captured automatically with Playwright (Chromium) from the real application running on "
        "127.0.0.1 in local mode. Deployment screenshots were captured the same way from a local server in public demo mode "
        "(pre-check) and from the public Streamlit Community Cloud URL (live). Technical evidence images are rendered HTML pages "
        "built from real source files and recorded command outputs; "
        "they are labelled \"Technical Evidence \u2014 Rendered Source Excerpts and Recorded Execution Logs\" and are not IDE or terminal screenshots.", "",
        "## Summary", "",
        f"- Application screenshots: {len(screens)} (expected 28)",
        f"- Technical evidence images: {len(tech)} (TECH_01-TECH_20 required; TECH_21 is an additional genuine debugging record)",
        *[f"- {group}s: {count}" + ("" if count else " (not captured yet)") for group, count in deployment_groups],
        f"- Images verified (exists, non-empty, valid PNG, dimensions, SHA-256 matches manifest): {verified} of {len(images)}",
        f"- Byte-identical duplicates: {'none' if not duplicates else '; '.join(', '.join(d) for d in duplicates)}",
        "- Near-duplicate detection: not automated; each screenshot was produced from a distinct application state by the capture script.",
        f"- Problems: {'none' if not problems else '; '.join(problems)}",
        "- Gallery: `evidence/gallery.html`; contact sheet: `evidence/contact_sheet_screenshots.png`", "",
    ]
    for group in ("Application screenshot", "Technical evidence", *(g for g, n in deployment_groups if n)):
        lines += [f"## {group}s", "",
                  "| Evidence ID | File | Captured | Caption | Feature | Command | Report section | Evidence type | Status | Limitations |",
                  "|---|---|---|---|---|---|---|---|---|---|"]
        for i in (x for x in images if x["group"] == group):
            lines.append("| " + " | ".join(cell(v) for v in (
                i["id"], f"`{i['file']}`", i["captured_at"], i["caption"], i["feature"], f"`{i['command']}`",
                i["report_section"], i["type"], f"{i['status']} ({i['check']})", i["limitation"])) + " |")
        lines.append("")
    lines += ["## Logs, test results, reports and diagrams", "",
              "| File | Description | Produced by | Report section | Modified | Bytes | Status |", "|---|---|---|---|---|---|---|"]
    for rel_path, description, command, section in OTHER_EVIDENCE:
        path = EVIDENCE / rel_path
        if path.exists():
            lines.append(f"| `evidence/{rel_path}` | {cell(description)} | `{command}` | {section} | {mtime(path)} | {path.stat().st_size:,} | Present |")
        else:
            lines.append(f"| `evidence/{rel_path}` | {cell(description)} | `{command}` | {section} | - | - | NOT PRESENT |")
    for folder, label in (("scan_results", "CLI scan output / sanitized scan JSON"), ("comparison", "Sanitized external-tool output"), ("logs", "Execution log")):
        listed = {r for r, *_ in OTHER_EVIDENCE}
        for path in sorted((EVIDENCE / folder).glob("*")):
            key = f"{folder}/{path.name}"
            if path.is_file() and key not in listed:
                lines.append(f"| `evidence/{key}` | {label} | see file header | - | {mtime(path)} | {path.stat().st_size:,} | Present |")
    lines += ["", "## Deployment evidence files", "", "| File | Modified | Bytes |", "|---|---|---|"]
    deployment_dir = EVIDENCE / "deployment"
    for path in sorted(deployment_dir.rglob("*")) if deployment_dir.exists() else []:
        if path.is_file() and path.suffix != ".png":
            lines.append(f"| `{path.relative_to(ROOT).as_posix()}` | {mtime(path)} | {path.stat().st_size:,} |")
    lines += ["", "## Chronological order of image evidence", ""]
    for i in sorted(images, key=lambda x: x["captured_at"]):
        lines.append(f"- {i['captured_at']} - {i['id']} - `{Path(i['file']).name}`")
    lines += ["", "## Limitations", "",
              "- Screenshots are regenerated on every run of the capture scripts; timestamps reflect the latest capture.",
              "- The dataset shown is synthetic. Results are not evidence of real-world accuracy.",
              "- No IDE or desktop screenshots were taken: browser automation cannot capture the Cursor desktop."]
    (EVIDENCE / "EVIDENCE_INDEX.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    cards = "".join(
        f'<figure><a href="{escape(Path(i["file"]).relative_to("evidence").as_posix())}"><img loading="lazy" src="{escape(Path(i["file"]).relative_to("evidence").as_posix())}"></a>'
        f'<figcaption><b>{escape(i["id"])}</b> - {escape(i["caption"])}<br><span>{escape(i["group"])} | {escape(i["captured_at"])} | {escape(i["status"])}</span></figcaption></figure>'
        for i in images)
    gallery = (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>SecretShield evidence gallery</title>'
               '<style>body{margin:0;padding:24px;background:#0b1220;color:#e2e8f0;font:14px "Segoe UI",Arial}'
               '.g{display:grid;grid-template-columns:repeat(auto-fill,minmax(360px,1fr));gap:16px}figure{margin:0;background:#121b2d;'
               'border:1px solid #1e293b;border-radius:10px;overflow:hidden}img{width:100%;height:240px;object-fit:cover;object-position:top;display:block}'
               'figcaption{padding:10px 12px;color:#cbd5e1}figcaption span{color:#64748b;font-size:12px}b{color:#5eead4}</style></head><body>'
               f'<h1>SecretShield evidence gallery</h1><p>Generated {escape(generated)}. {len(screens)} live application screenshots, {len(tech)} rendered '
               f'technical evidence images and {sum(n for _, n in deployment_groups)} deployment screenshots. '
               f'Click an image to open it at full size.</p><div class="g">{cards}</div></body></html>')
    (EVIDENCE / "gallery.html").write_text(gallery, encoding="utf-8")
    sheet = contact_sheet(screens)
    print(f"index: {verified}/{len(images)} images verified; duplicates: {duplicates or 'none'}; problems: {problems or 'none'}")
    print(f"contact sheet: {sheet.relative_to(ROOT) if sheet else 'not generated'}")
    return 0 if not problems and len(screens) == 28 and len(tech) >= 20 else 1


if __name__ == "__main__":
    sys.exit(main())
