"""SecretShield command-line interface.

Usage:
    python cli.py scan samples/vulnerable_sample.py
    python cli.py scan samples/vulnerable_sample.py --output evidence/scan_results/vulnerable_scan.json

Exit codes: 0 = no findings, 1 = findings reported, 2 = input error.
Output is plain ASCII so it displays correctly in Windows and Linux terminals.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from remediation import get_guidance
from reporting import build_report, report_to_json
from scanner import generate_summary, scan_file
from utils import ScanError

LINE = "=" * 72
THIN = "-" * 72


def format_text(result) -> str:
    """Human-readable, sanitized scan output."""
    summary = generate_summary(result.findings)
    out = [LINE, "SecretShield - Hardcoded Secret Scan", LINE,
           f"File scanned : {result.filename}",
           f"Lines scanned: {result.lines_scanned}",
           f"Scanned at   : {result.scanned_at}",
           f"Findings     : {summary['total_findings']}", ""]
    for warning in result.warnings:
        out.append(f"[warning] {warning}")
    for f in result.findings:
        fix = get_guidance(f)["fix"]
        out += [
            THIN,
            f"[{f.finding_id}] {f.vulnerability_type}  ({f.rule_id}, {f.cwe_reference})",
            f"  Line       : {f.line_number}" + (f"   Variable: {f.variable_name}" if f.variable_name else ""),
            f"  Severity   : {f.severity:<7}  Confidence: {f.confidence}",
            f"  Masked     : {f.masked_secret}",
            f"  Risk       : {f.security_risk}",
            f"  Fix        : {fix}",
        ]
        if f.context_note:
            out.append(f"  Note       : {f.context_note}")
    out += [LINE, "Summary", LINE,
            f"Total findings      : {summary['total_findings']}",
            "By severity         : " + ", ".join(f"{k} {v}" for k, v in summary["by_severity"].items()),
            "By confidence       : " + ", ".join(f"{k} {v}" for k, v in summary["by_confidence"].items())]
    for vtype, count in summary["by_type"].items():
        out.append(f"  - {vtype}: {count}")
    out += [f"Rules triggered     : {summary['rules_triggered_count']} of {summary['supported_rules_count']} "
            f"({', '.join(summary['rules_triggered']) or 'none'})",
            f"Heuristic risk score: {summary['risk_score']}/100 ({summary['risk_level']})",
            "Note: heuristic indicator, not a CVSS score. Zero findings does not prove the code is secure.",
            LINE]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secretshield", description="Detect hardcoded secrets in a local source file.")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan one supported file")
    scan.add_argument("path", help="file to scan (.py .js .json .env .txt .yaml .yml)")
    scan.add_argument("--output", "-o", help="save a sanitized JSON report to this path")
    scan.add_argument("--json", action="store_true", help="print the sanitized JSON report instead of text")
    args = parser.parse_args(argv)

    try:
        result = scan_file(args.path)
    except ScanError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    report_json = report_to_json(build_report(result))
    print(report_json if args.json else format_text(result))

    if args.output:
        output = Path(args.output)
        if output.resolve() == Path(args.path).resolve():
            print("Error: the output path must not be the scanned file.", file=sys.stderr)
            return 2
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(report_json + "\n", encoding="utf-8")
        print(f"Sanitized JSON report saved to: {output.as_posix()}")
    return 1 if result.findings else 0


if __name__ == "__main__":
    sys.exit(main())
