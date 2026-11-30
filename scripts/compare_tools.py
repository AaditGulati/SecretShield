"""Small controlled comparison: SecretShield vs detect-secrets vs Gitleaks.

    python scripts/compare_tools.py

Experiment A - the synthetic sample files as written (values contain words
such as "demo", "fake", "test").
Experiment B - a generated copy of vulnerable_sample.py in which each secret
value is replaced by a seeded random string (still synthetic and
non-functional). This checks whether the obviously fake wording in A
penalises tools that filter likely-fake values.

Matching is done at LINE level (file + line), because each tool names
categories differently. External tool outputs are saved without secret
values or hashes. Gitleaks is used only if tools/gitleaks/gitleaks(.exe) or
`gitleaks` on PATH exists; otherwise it is recorded as NOT EXECUTED.

Outputs: evidence/comparison/
"""

from __future__ import annotations

import json
import os
import random
import re
import shutil
import string
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

OUT = ROOT / "evidence" / "comparison"
SAMPLES = ROOT / "samples"
EXE = ".exe" if os.name == "nt" else ""


def ground_truth() -> dict[str, set[int]]:
    data = json.loads((SAMPLES / "ground_truth.json").read_text(encoding="utf-8"))
    return {name: {e["line"] for e in labels["expected"]} for name, labels in data["samples"].items()}


def score(reported: dict[str, set[int]], expected: dict[str, set[int]]) -> dict:
    tp = fp = fn = 0
    per_file = {}
    for name, exp in expected.items():
        rep = reported.get(name, set())
        per_file[name] = {"reported_lines": sorted(rep), "tp": len(rep & exp), "fp": len(rep - exp), "fn": len(exp - rep),
                          "missed_lines": sorted(exp - rep), "extra_lines": sorted(rep - exp)}
        tp, fp, fn = tp + len(rep & exp), fp + len(rep - exp), fn + len(exp - rep)
    precision = None if tp + fp == 0 else round(tp / (tp + fp), 4)
    recall = None if tp + fn == 0 else round(tp / (tp + fn), 4)
    if precision is None or recall is None or precision + recall == 0:
        f1 = None
    else:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1, "per_file": per_file}


def run_secretshield(base: Path, files: list[str], tag: str) -> dict:
    from scanner import __version__, scan_file

    start = time.perf_counter()
    reported = {name: {f.line_number for f in scan_file(base / name).findings} for name in files}
    seconds = time.perf_counter() - start
    return {"tool": "SecretShield", "version": __version__, "status": "EXECUTED",
            "command": "scanner.scan_file() for each sample (in-process)", "configuration": "default 5 rules",
            "seconds": round(seconds, 3), "reported": reported}


def run_detect_secrets(base: Path, files: list[str], tag: str) -> dict:
    exe = Path(sys.executable).parent / f"detect-secrets{EXE}"
    if not exe.exists():
        return {"tool": "detect-secrets", "status": "NOT EXECUTED", "reason": "detect-secrets is not installed"}
    version = subprocess.run([str(exe), "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
    start = time.perf_counter()
    completed = subprocess.run([str(exe), "scan", *files], cwd=base, capture_output=True, text=True, timeout=180)
    seconds = time.perf_counter() - start
    if completed.returncode != 0:
        return {"tool": "detect-secrets", "version": version, "status": "FAILED", "reason": completed.stderr[-500:]}
    data = json.loads(completed.stdout)
    sanitized, reported = {}, {}
    for path, items in data.get("results", {}).items():
        name = Path(path).name
        sanitized[name] = [{"type": i["type"], "line_number": i["line_number"]} for i in items]
        reported[name] = {i["line_number"] for i in items}
    (OUT / f"detect_secrets_{tag}_sanitized.json").write_text(json.dumps(
        {"note": "hashed_secret values removed by SecretShield before saving", "version": data.get("version"),
         "plugins_used": [p["name"] for p in data.get("plugins_used", [])], "results": sanitized}, indent=2), encoding="utf-8")
    return {"tool": "detect-secrets", "version": version, "status": "EXECUTED",
            "command": "detect-secrets scan <each sample file>", "configuration": "default plugins and filters",
            "seconds": round(seconds, 3), "reported": reported}


def find_gitleaks() -> Path | None:
    local = ROOT / "tools" / "gitleaks" / f"gitleaks{EXE}"
    if local.exists():
        return local
    found = shutil.which("gitleaks")
    return Path(found) if found else None


def run_gitleaks(base: Path, files: list[str], tag: str) -> dict:
    exe = find_gitleaks()
    if exe is None:
        return {"tool": "Gitleaks", "status": "NOT EXECUTED", "reason": "gitleaks binary not found (tools/gitleaks/ or PATH)"}
    version = subprocess.run([str(exe), "version"], capture_output=True, text=True, timeout=60).stdout.strip()
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        args = [str(exe), "dir", ".", "--report-format", "json", "--report-path", str(report),
                "--redact", "--no-banner", "--exit-code", "0"]
        start = time.perf_counter()
        completed = subprocess.run(args, cwd=base, capture_output=True, text=True, timeout=180)
        seconds = time.perf_counter() - start
        if completed.returncode != 0 or not report.exists():
            return {"tool": "Gitleaks", "version": version, "status": "FAILED", "reason": (completed.stderr or completed.stdout)[-500:]}
        items = json.loads(report.read_text(encoding="utf-8") or "[]")
    reported: dict[str, set[int]] = {}
    sanitized = []
    for item in items:
        name = Path(item["File"]).name
        if name not in files:
            continue
        reported.setdefault(name, set()).add(item["StartLine"])
        sanitized.append({"RuleID": item["RuleID"], "Description": item.get("Description", ""), "File": name,
                          "StartLine": item["StartLine"], "EndLine": item.get("EndLine"), "Entropy": item.get("Entropy")})
    (OUT / f"gitleaks_{tag}_sanitized.json").write_text(json.dumps(
        {"note": "Run with --redact; Secret, Match and Line fields removed by SecretShield before saving",
         "version": version, "findings": sanitized}, indent=2), encoding="utf-8")
    return {"tool": "Gitleaks", "version": version, "status": "EXECUTED",
            "command": "gitleaks dir . --report-format json --redact --no-banner --exit-code 0",
            "configuration": "default built-in rules (no custom config)", "seconds": round(seconds, 3), "reported": reported}


def randomised_variant(target: Path, secret_lines: set[int]) -> None:
    """Copy vulnerable_sample.py, replacing each secret value on a labelled
    line with a seeded random string. Line numbers stay identical."""
    rng = random.Random(2026)
    alphabet = string.ascii_letters + string.digits

    def token(length: int = 24) -> str:
        return "".join(rng.choice(alphabet) for _ in range(length))

    lines = (SAMPLES / "vulnerable_sample.py").read_text(encoding="utf-8").split("\n")
    for number in sorted(secret_lines):
        line = lines[number - 1]
        if "-----BEGIN" in line:
            continue  # the key body lines are already random-looking base64
        if "://" in line:
            line = re.sub(r"(://[^:/@\s]*:)([^@\s\"]+)(@)", lambda m: m.group(1) + token(18) + m.group(3), line)
        elif "Bearer" in line:
            line = re.sub(r"(Bearer\s+)([\w\-.]+)", lambda m: m.group(1) + token(32), line)
        else:
            line = re.sub(r'=\s*"([^"]+)"', lambda m: f'= "{token()}"', line)
        lines[number - 1] = line
    target.write_text("\n".join(lines), encoding="utf-8")


def experiment(base: Path, expected: dict[str, set[int]], tag: str) -> list[dict]:
    files = list(expected)
    tools = []
    for runner in (run_secretshield, run_detect_secrets, run_gitleaks):
        result = runner(base, files, tag)
        if result["status"] == "EXECUTED":
            result.update(score(result.pop("reported"), expected))
        tools.append(result)
        print(f"[{tag}] {result['tool']}: {result['status']} {result.get('version', '')}")
    return tools


def fmt(v) -> str:
    return "undefined" if v is None else f"{v:.4f}"


def table(tools: list[dict]) -> list[str]:
    lines = ["| Tool | Version | Status | TP | FP | FN | Precision | Recall | F1 | Seconds |", "|---|---|---|---|---|---|---|---|---|---|"]
    for t in tools:
        if t["status"] == "EXECUTED":
            lines.append(f"| {t['tool']} | {t['version']} | {t['status']} | {t['tp']} | {t['fp']} | {t['fn']} | "
                         f"{fmt(t['precision'])} | {fmt(t['recall'])} | {fmt(t['f1'])} | {t['seconds']} |")
        else:
            lines.append(f"| {t['tool']} | {t.get('version', '-')} | {t['status']}: {t.get('reason', '')} | - | - | - | - | - | - | - |")
    return lines


def details(tools: list[dict]) -> list[str]:
    lines = []
    for t in tools:
        if t["status"] != "EXECUTED":
            continue
        lines += [f"#### {t['tool']}", "", f"Command: `{t['command']}`  ", f"Configuration: {t['configuration']}", "",
                  "| File | TP | FP | FN | Missed lines | Extra lines |", "|---|---|---|---|---|---|"]
        for name, d in t["per_file"].items():
            lines.append(f"| {name} | {d['tp']} | {d['fp']} | {d['fn']} | {d['missed_lines'] or '-'} | {d['extra_lines'] or '-'} |")
        lines.append("")
    return lines


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    expected = ground_truth()
    tools_a = experiment(SAMPLES, expected, "experiment_a")

    expected_b = {"vulnerable_sample.py": expected["vulnerable_sample.py"]}
    with tempfile.TemporaryDirectory() as tmp:
        randomised_variant(Path(tmp) / "vulnerable_sample.py", expected_b["vulnerable_sample.py"])
        tools_b = experiment(Path(tmp), expected_b, "experiment_b")

    output = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "matching": "line-level (file + line); categories ignored because each tool labels them differently",
        "experiment_a": {"description": "Synthetic samples as written (values contain 'demo', 'fake', 'test' wording)",
                         "dataset": list(expected), "expected_secret_lines": sum(len(v) for v in expected.values()),
                         "tools": tools_a},
        "experiment_b": {"description": "vulnerable_sample.py with each secret value replaced by a seeded random string (seed 2026); still synthetic",
                         "dataset": ["vulnerable_sample.py (randomised copy, temporary)"],
                         "expected_secret_lines": len(expected_b["vulnerable_sample.py"]), "tools": tools_b},
        "caveats": [
            "Tiny synthetic dataset written by the SecretShield author alongside its rules: strongly biased in SecretShield's favour.",
            "External tools were run with default configuration; tuning could change their results.",
            "Timings include process start-up for external tools and are not a performance benchmark.",
            "Ground-truth labels are provisional until reviewed by the student.",
        ],
    }
    (OUT / "comparison_results.json").write_text(json.dumps(output, indent=2), encoding="utf-8")

    lines = ["# Comparative Evaluation (actual execution)", "", f"Generated: {output['generated_at']}", "",
             f"Matching: {output['matching']}", "",
             "## Experiment A - synthetic samples as written", "",
             f"Dataset: {', '.join(expected)} ({output['experiment_a']['expected_secret_lines']} expected secret lines)", ""]
    lines += table(tools_a) + ["", "### Per-file details", ""] + details(tools_a)
    lines += ["## Experiment B - randomised values (vulnerable_sample.py copy)", "",
              output["experiment_b"]["description"] + f" - {output['experiment_b']['expected_secret_lines']} expected secret lines.", ""]
    lines += table(tools_b) + ["", "### Per-file details", ""] + details(tools_b)
    lines += ["## Caveats", ""] + [f"- {c}" for c in output["caveats"]]
    (OUT / "comparison_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
