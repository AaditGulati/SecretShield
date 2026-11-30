"""Evaluate SecretShield against the synthetic ground truth.

    python scripts/evaluate.py

Matching rule: a finding is a true positive (TP) when filename, line and
rule_id all match an expected label. Anything else reported is a false
positive (FP); any expected label not reported is a false negative (FN).
Metrics are computed from the actual scan; nothing is hardcoded.

Outputs: evidence/test_results/evaluation_results.{json,md}
"""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from remediation import apply_fixes, compare_scans  # noqa: E402
from scanner import scan_file, scan_text  # noqa: E402

OUT = ROOT / "evidence" / "test_results"
SAMPLES = ROOT / "samples"


def ratio(numerator: int, denominator: int) -> float | None:
    return None if denominator == 0 else round(numerator / denominator, 4)


def f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None or precision + recall == 0:
        return None
    return round(2 * precision * recall / (precision + recall), 4)


def fmt(value) -> str:
    return "undefined (0 denominator)" if value is None else f"{value:.4f}"


def evaluate(min_confidence: str | None = None) -> dict:
    truth = json.loads((SAMPLES / "ground_truth.json").read_text(encoding="utf-8"))
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    per_sample, totals = {}, {"tp": 0, "fp": 0, "fn": 0, "negatives": 0, "negatives_flagged": 0}
    for name, labels in truth["samples"].items():
        findings = scan_file(SAMPLES / name).findings
        if min_confidence:
            findings = [f for f in findings if order[f.confidence] >= order[min_confidence]]
        reported = {(f.line_number, f.rule_id) for f in findings}
        expected = {(e["line"], e["rule_id"]) for e in labels["expected"]}
        negative_lines = {n["line"] for n in labels.get("negatives", [])}
        tp, fp, fn = reported & expected, reported - expected, expected - reported
        flagged_negatives = {line for line, _ in reported} & negative_lines
        per_sample[name] = {
            "expected": len(expected), "reported": len(reported), "tp": len(tp), "fp": len(fp), "fn": len(fn),
            "fp_items": sorted(f"line {l} {r}" for l, r in fp), "fn_items": sorted(f"line {l} {r}" for l, r in fn),
            "labelled_negatives": len(negative_lines), "labelled_negatives_flagged": len(flagged_negatives),
        }
        totals["tp"] += len(tp)
        totals["fp"] += len(fp)
        totals["fn"] += len(fn)
        totals["negatives"] += len(negative_lines)
        totals["negatives_flagged"] += len(flagged_negatives)
    precision = ratio(totals["tp"], totals["tp"] + totals["fp"])
    recall = ratio(totals["tp"], totals["tp"] + totals["fn"])
    return {
        "filter": f"confidence >= {min_confidence}" if min_confidence else "all findings",
        "per_sample": per_sample,
        "tp": totals["tp"], "fp": totals["fp"], "fn": totals["fn"],
        "precision": precision, "recall": recall, "f1": f1(precision, recall),
        "labelled_negative_lines": totals["negatives"],
        "labelled_negative_lines_flagged": totals["negatives_flagged"],
        "labelled_negative_lines_correctly_ignored": totals["negatives"] - totals["negatives_flagged"],
    }


def before_after() -> dict:
    vuln = scan_file(SAMPLES / "vulnerable_sample.py")
    secure = scan_text((SAMPLES / "secure_sample.py").read_text(encoding="utf-8"), "vulnerable_sample.py")
    code = (SAMPLES / "vulnerable_sample.py").read_text(encoding="utf-8")
    auto = apply_fixes(code, vuln.findings)
    auto_scan = scan_text(auto["code"], "vulnerable_sample.py")
    keep = ("before_total", "after_total", "resolved_count", "remaining_count", "new_count",
            "reduction_percent", "before_risk_score", "after_risk_score")
    manual = compare_scans(vuln, secure)
    automatic = compare_scans(vuln, auto_scan)
    return {
        "manual_secure_rewrite": {k: manual[k] for k in keep},
        "automatic_replacements_only": {k: automatic[k] for k in keep} | {
            "replacements_applied": len(auto["applied"]), "manual_changes_needed": len(auto["manual"]),
            "remaining_rules": sorted(f["rule_id"] for f in automatic["remaining"]),
        },
    }


def test_counts() -> dict:
    result = {}
    pytest_file = OUT / "pytest_latest.txt"
    if pytest_file.exists():
        text = pytest_file.read_text(encoding="utf-8", errors="replace")
        summary = re.findall(r"=+ (.*?) in [\d.]+s", text)
        line = summary[-1] if summary else ""
        counts = {k: int(v) for v, k in re.findall(r"(\d+) (passed|failed|error|errors|skipped)", line)}
        result["pytest"] = {"source": "evidence/test_results/pytest_latest.txt", "summary_line": line,
                            "passed": counts.get("passed", 0), "failed": counts.get("failed", 0),
                            "errors": counts.get("error", 0) + counts.get("errors", 0),
                            "total": sum(counts.values())}
    browser_file = ROOT / "evidence" / "browser_tests" / "browser_test_results.json"
    if browser_file.exists():
        data = json.loads(browser_file.read_text(encoding="utf-8"))
        result["browser"] = {"source": "evidence/browser_tests/browser_test_results.json", "executed_at": data["executed_at"],
                             "total": data["total"], "passed": data["passed"], "failed": data["failed"]}
    return result


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    results = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "dataset": "SecretShield synthetic samples (samples/*.py, *.json, *.env) with PROVISIONAL ground truth",
        "caveat": "Limited synthetic dataset written alongside the rules; results are not evidence of production-grade accuracy.",
        "all_findings": evaluate(),
        "medium_or_high_confidence": evaluate("MEDIUM"),
        "before_after": before_after(),
        "tests": test_counts(),
    }
    (OUT / "evaluation_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    lines = ["# SecretShield Evaluation Results (actual measurement)", "",
             f"Generated: {results['generated_at']}", "", f"> {results['caveat']}", "",
             "Ground-truth labels are provisional until reviewed by the student (samples/ground_truth.json).", ""]
    for key in ("all_findings", "medium_or_high_confidence"):
        r = results[key]
        lines += [f"## Detection metrics - {r['filter']}", "",
                  "| Sample | Expected | Reported | TP | FP | FN | FP items | FN items |", "|---|---|---|---|---|---|---|---|"]
        for name, s in r["per_sample"].items():
            lines.append(f"| {name} | {s['expected']} | {s['reported']} | {s['tp']} | {s['fp']} | {s['fn']} | "
                         f"{', '.join(s['fp_items']) or '-'} | {', '.join(s['fn_items']) or '-'} |")
        lines += ["", f"- True positives: {r['tp']}", f"- False positives: {r['fp']}", f"- False negatives: {r['fn']}",
                  f"- Precision = TP / (TP + FP) = {fmt(r['precision'])}",
                  f"- Recall = TP / (TP + FN) = {fmt(r['recall'])}",
                  f"- F1 = 2PR / (P + R) = {fmt(r['f1'])}",
                  f"- Labelled benign lines: {r['labelled_negative_lines']}, of which flagged: {r['labelled_negative_lines_flagged']}", ""]
    ba = results["before_after"]
    lines += ["## Before and after remediation (vulnerable_sample.py)", "",
              "| Scenario | Before | After | Resolved | Remaining | New | Reduction | Risk before | Risk after |",
              "|---|---|---|---|---|---|---|---|---|"]
    for label, key in (("Secure rewrite (secure_sample.py)", "manual_secure_rewrite"), ("Automatic replacements only", "automatic_replacements_only")):
        d = ba[key]
        reduction = "undefined" if d["reduction_percent"] is None else f"{d['reduction_percent']}%"
        lines.append(f"| {label} | {d['before_total']} | {d['after_total']} | {d['resolved_count']} | {d['remaining_count']} | "
                     f"{d['new_count']} | {reduction} | {d['before_risk_score']} | {d['after_risk_score']} |")
    auto = ba["automatic_replacements_only"]
    lines += ["", f"Automatic replacements applied: {auto['replacements_applied']}; findings needing manual changes: "
              f"{auto['manual_changes_needed']} (rules: {', '.join(auto['remaining_rules']) or 'none'}).", ""]
    tests = results["tests"]
    lines += ["## Automated test counts", ""]
    if "pytest" in tests:
        t = tests["pytest"]
        lines.append(f"- pytest: {t['total']} collected results - {t['passed']} passed, {t['failed']} failed, {t['errors']} errors "
                     f"(`{t['summary_line']}`, source {t['source']})")
    else:
        lines.append("- pytest: NOT EXECUTED before this evaluation run")
    if "browser" in tests:
        t = tests["browser"]
        lines.append(f"- Browser (Playwright) journey: {t['total']} steps - {t['passed']} passed, {t['failed']} failed (executed {t['executed_at']})")
    else:
        lines.append("- Browser tests: NOT EXECUTED before this evaluation run")
    (OUT / "evaluation_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
