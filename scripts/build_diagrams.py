"""Generate the architecture and threat-model data-flow diagrams as SVG.

    python scripts/build_diagrams.py

Output: evidence/diagrams/architecture.svg, evidence/diagrams/threat_model_dataflow.svg
"""

from __future__ import annotations

from html import escape
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "evidence" / "diagrams"
FONT = "Segoe UI, Arial, Helvetica, sans-serif"
INK, MUTED, TEAL = "#0f172a", "#475569", "#0d9488"


class Svg:
    def __init__(self, width: int, height: int, title: str):
        self.width, self.height = width, height
        self.parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" font-family="{FONT}">',
            '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            f'<path d="M0,0 L10,5 L0,10 z" fill="{MUTED}"/></marker></defs>',
            f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
            f'<text x="{width / 2}" y="36" text-anchor="middle" font-size="22" font-weight="700" fill="{INK}">{escape(title)}</text>',
        ]

    def boundary(self, x, y, w, h, label, color=TEAL, fill="#f0fdfa"):
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{fill}" stroke="{color}" stroke-width="2" stroke-dasharray="9 6"/>')
        self.parts.append(f'<text x="{x + 16}" y="{y + 24}" font-size="14" font-weight="600" fill="{color}">{escape(label)}</text>')

    def box(self, x, y, w, h, title, lines=(), fill="#ffffff", stroke="#334155", tag=None):
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>')
        self.parts.append(f'<text x="{x + 14}" y="{y + 26}" font-size="15" font-weight="700" fill="{INK}">{escape(title)}</text>')
        for i, line in enumerate(lines):
            self.parts.append(f'<text x="{x + 14}" y="{y + 48 + i * 18}" font-size="12.5" fill="{MUTED}">{escape(line)}</text>')
        if tag:
            self.parts.append(f'<rect x="{x + w - 58}" y="{y - 11}" width="54" height="22" rx="11" fill="#fee2e2" stroke="#dc2626"/>')
            self.parts.append(f'<text x="{x + w - 31}" y="{y + 4}" text-anchor="middle" font-size="11.5" font-weight="700" fill="#b91c1c">{escape(tag)}</text>')

    def arrow(self, points, label=None, label_at=None, dashed=False):
        path = " ".join(f"{px},{py}" for px, py in points)
        dash = ' stroke-dasharray="6 5"' if dashed else ""
        self.parts.append(f'<polyline points="{path}" fill="none" stroke="{MUTED}" stroke-width="1.8"{dash} marker-end="url(#arrow)"/>')
        if label:
            lx, ly = label_at or points[0]
            self.parts.append(f'<text x="{lx}" y="{ly}" font-size="12" font-style="italic" fill="{MUTED}">{escape(label)}</text>')

    def text(self, x, y, value, size=12.5, color=MUTED, weight="400"):
        self.parts.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{color}">{escape(value)}</text>')

    def save(self, path: Path) -> None:
        path.write_text("\n".join(self.parts + ["</svg>"]) + "\n", encoding="utf-8")


def architecture() -> Svg:
    s = Svg(1280, 700, "SecretShield architecture - local-first, single Python process")
    s.box(30, 120, 200, 76, "User (student)", ["Browser on the same machine", "or a terminal"], fill="#f8fafc")
    s.box(30, 300, 200, 94, "Input", ["Pasted code, uploaded file", "or synthetic sample", ".py .js .json .env .txt .yaml"], fill="#f8fafc")
    s.box(30, 520, 200, 94, "Outputs", ["Masked findings on screen", "Sanitized JSON / HTML", "report (download / --output)"], fill="#f8fafc")
    s.boundary(270, 70, 980, 600, "SecretShield process (local: 127.0.0.1; hosted: public demo mode) - no network calls, no database, nothing written unless exported")

    s.box(300, 120, 250, 92, "Streamlit UI  (app.py)", ["6 pages, session state in memory", "escaped HTML rendering", "demo loaders, editor, downloads"], fill="#ecfeff")
    s.box(300, 250, 250, 76, "CLI  (cli.py)", ["python cli.py scan <file>", "text or --json, exit codes 0/1/2"], fill="#ecfeff")
    s.box(620, 120, 280, 110, "Input validation  (utils.py)", ["extension allow-list", "1 MB limit before reading", "NUL / binary check, strict UTF-8", "filename sanitising"])
    s.box(620, 270, 280, 146, "Detection engine", ["scanner.py + rules.py", "regex rules SS001-SS005 (CWE-798)", "context + placeholder filters", "confidence (length, entropy)", "severity, de-duplication", "heuristic risk score 0-100"])
    s.box(620, 456, 280, 92, "Finding model  (models.py)", ["line, column, rule, severity,", "confidence, masked value only", "raw span never exported"])
    s.box(950, 120, 270, 110, "Remediation  (remediation.py)", ["plain-language guidance", "secure example per rule/language", "line-level fix preview", "apply_fixes on an in-memory copy"])
    s.box(950, 270, 270, 110, "Verification", ["rescan corrected copy with the", "same engine; compare_scans():", "resolved / remaining / new,", "reduction %, risk before/after"])
    s.box(950, 420, 270, 110, "Reporting  (reporting.py)", ["sanitized JSON (no raw values)", "HTML: every value escaped,", "no scripts, restrictive CSP", "controls + limitations included"])
    s.box(620, 586, 600, 60, "Original files are never modified", ["Samples and uploads are read-only; edits live only in the workspace copy"], fill="#fefce8", stroke="#ca8a04")

    s.arrow([(230, 158), (300, 158)])
    s.arrow([(130, 196), (130, 288), (300, 288)], "paths / files", (140, 278))
    s.arrow([(230, 347), (260, 347), (260, 300), (300, 300)])
    s.arrow([(550, 160), (620, 160)])
    s.arrow([(550, 288), (585, 288), (585, 200), (620, 200)])
    s.arrow([(760, 230), (760, 270)])
    s.arrow([(760, 416), (760, 456)])
    s.arrow([(900, 500), (925, 500), (925, 175), (950, 175)], "findings", (906, 160))
    s.arrow([(1085, 230), (1085, 270)], "corrected copy", (1094, 256))
    s.arrow([(950, 325), (900, 325)], "rescan", (905, 316))
    s.arrow([(1085, 380), (1085, 420)])
    s.arrow([(1220, 475), (1240, 475), (1240, 680), (130, 680), (130, 614)], "sanitized report", (600, 674))
    return s


def threat_model() -> Svg:
    s = Svg(1280, 640, "SecretShield data flow, trust boundaries and threats (T01-T13)")
    s.box(30, 110, 220, 92, "User", ["pastes / uploads code", "or runs the CLI", "(untrusted input)"], fill="#fff7ed", stroke="#ea580c")
    s.box(30, 290, 220, 92, "Source code under test", ["may contain real secrets (T01)", "may be malicious, huge,", "binary or malformed"], fill="#fff7ed", stroke="#ea580c", tag="T01")
    s.boundary(290, 70, 700, 520, "Trust boundary 1: SecretShield process on 127.0.0.1", color="#0f766e")
    s.box(320, 110, 300, 110, "Input validation", ["extension allow-list (T06)", "size limit before read (T05)", "binary / UTF-8 checks (T06)", "filename sanitising (T07)"], tag="T05")
    s.box(320, 260, 300, 110, "Detection engine", ["text-only regex matching (T04)", "no eval / exec / import", "context filters (T08)", "documented blind spots (T09)"], tag="T04")
    s.box(660, 110, 300, 110, "Findings + masking", ["fixed ******** mask (T02)", "raw span internal only", "no persistence (T11)"], tag="T02")
    s.box(660, 260, 300, 110, "Remediation + verification", ["simple single-line fixes only", "edits an in-memory copy (T10)", "rescan with the same engine"], tag="T10")
    s.box(320, 420, 640, 84, "Presentation boundary (trust boundary 2)", ["Streamlit views: values html-escaped (T07)  |  reports: masked + escaped, no scripts, CSP (T03)",
                                                                           "Local: 127.0.0.1, XSRF on, telemetry off (T12)  |  hosted public demo: no visitor input (T13)"], fill="#ecfeff", tag="T03")
    s.box(1030, 110, 220, 92, "Browser on same host", ["renders escaped views", "(T07, T12)"], fill="#f8fafc")
    s.box(1030, 290, 220, 92, "Exported report", ["JSON / HTML, masked,", "user-controlled storage"], fill="#f8fafc")
    s.box(1030, 470, 220, 92, "Network", ["not used by the engine;", "trust boundary 3 (T12);", "hosted demo: boundary 4 (T13)"], fill="#f1f5f9", stroke="#94a3b8")

    s.arrow([(250, 156), (320, 156)])
    s.arrow([(250, 336), (285, 336), (285, 190), (320, 190)])
    s.arrow([(470, 220), (470, 260)])
    s.arrow([(620, 300), (640, 300), (640, 165), (660, 165)])
    s.arrow([(810, 220), (810, 260)])
    s.arrow([(810, 370), (810, 420)])
    s.arrow([(960, 450), (1000, 450), (1000, 156), (1030, 156)])
    s.arrow([(960, 480), (1010, 480), (1010, 336), (1030, 336)])
    s.arrow([(1140, 470), (1140, 382)], dashed=True)
    s.text(1150, 432, "no connection", 12, "#94a3b8")
    s.text(320, 548, "T08 false positives and T09 false negatives are reliability threats of the rule set; T10 improper remediation", 12.5)
    s.text(320, 568, "is limited by applying fixes only to a copy and verifying with a rescan. See docs/THREAT_MODEL.md for all 12 threats.", 12.5)
    return s


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    architecture().save(OUT / "architecture.svg")
    threat_model().save(OUT / "threat_model_dataflow.svg")
    print(f"wrote {OUT / 'architecture.svg'} and {OUT / 'threat_model_dataflow.svg'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
