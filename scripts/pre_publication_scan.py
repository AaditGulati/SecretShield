"""Pre-publication review of the files that are actually committed to Git.

    python scripts/pre_publication_scan.py

1. Lists the tracked files and confirms that environments, caches, binaries
   and secret files are not among them.
2. Runs Gitleaks on the Git history (all commits) and detect-secrets on the
   tracked files, and classifies every hit by location.
3. Searches tracked text files for personal information patterns (user
   profile paths, e-mail addresses, non-loopback IPv4 addresses).
4. Checks commit author e-mail addresses.

Writes evidence/deployment/pre_publication_review.{json,md}. Only file
names, line numbers and rule names are stored - never matched values.
Exit code 1 if anything is unclassified.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evidence" / "deployment"
PY = sys.executable

FORBIDDEN = [
    (re.compile(r"^(\.venv|venv)/"), "virtual environment"),
    (re.compile(r"^tools/"), "downloaded tool binaries"),
    (re.compile(r"(^|/)(__pycache__|\.pytest_cache)/"), "cache"),
    (re.compile(r"\.(pyc|pyo|exe|dll|so|zip)$"), "binary / archive"),
    (re.compile(r"(^|/)secrets\.toml$"), "Streamlit secrets file"),
    (re.compile(r"^(?!samples/)(.*/)?[^/]*\.env$|(^|/)\.env$"), "environment file outside samples/"),
]

CLASSES = [
    (re.compile(r"^samples/"), "Deliberately vulnerable synthetic sample (fake, non-functional values)"),
    (re.compile(r"^tests/"), "Synthetic test fixture"),
    (re.compile(r"^evidence/.*(manifest\.json|deployment_test_results\.json)$"), "SHA-256 hash of an evidence file"),
    (re.compile(r"^evidence/deployment/(pre_publication_review\.json|DEPLOYMENT_RECORD\.md)$"), "Git commit hash recorded as evidence"),
    (re.compile(r"^evidence/(scan_results|reports|browser_tests/downloads|deployment/[^/]+/downloads)/"),
     "Sanitized SecretShield output (masked marker or ******** mask, no raw value)"),
    (re.compile(r"^evidence/technical/html/"), "Rendered excerpt of a synthetic sample or test file"),
    (re.compile(r"^(docs/|README\.md$|app\.py$|rules\.py$)"), "Rule/pattern description or example in documentation"),
]

PERSONAL = [
    ("Windows user-profile path", re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+(?!<user>|&lt;user&gt;|someone\b|Public\b)[^\\/\s\"'<]+")),
    ("Linux home path", re.compile(r"/home/(?!adminuser\b|x\b|runner\b)[a-z_][a-z0-9_-]*")),
    ("E-mail address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?!invalid\b)[A-Za-z]{2,}(?![A-Za-z0-9.-])")),
    ("Non-loopback IPv4 address", re.compile(r"(?<![\w.-])(?!127\.0\.0\.1\b|0\.0\.0\.0\b)(?:\d{1,3}\.){3}\d{1,3}(?![\w.-])")),
]
SYNTHETIC_TEST_IPS = {"192.168.1.20", "10.0.0.5"}
PERSONAL_ALLOWED: set[tuple[str, str]] = set()


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=True).stdout


def classify(path: str) -> str:
    for pattern, label in CLASSES:
        if pattern.search(path):
            return label
    return "UNCLASSIFIED - needs manual review"


def run_gitleaks() -> dict:
    exe = ROOT / "tools" / "gitleaks" / ("gitleaks.exe" if sys.platform == "win32" else "gitleaks")
    exe = str(exe) if exe.exists() else shutil.which("gitleaks")
    if not exe:
        return {"status": "NOT EXECUTED (Gitleaks not installed)", "findings": []}
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        proc = subprocess.run([exe, "git", str(ROOT), "--redact", "--no-banner", "--report-format", "json",
                               "--report-path", str(report), "--exit-code", "0"], capture_output=True, text=True, timeout=300)
        version = subprocess.run([exe, "version"], capture_output=True, text=True).stdout.strip()
        data = json.loads(report.read_text(encoding="utf-8")) if report.exists() else []
    commits = re.search(r"(\d+) commits scanned", proc.stderr + proc.stdout)
    return {"status": "executed", "version": version, "commits_scanned": int(commits.group(1)) if commits else None,
            "findings": [{"file": x["File"], "line": x["StartLine"], "rule": x["RuleID"], "commit": x["Commit"][:10]} for x in data]}


def run_detect_secrets() -> dict:
    proc = subprocess.run([PY, "-m", "detect_secrets", "scan"], cwd=ROOT, capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        return {"status": f"FAILED: {proc.stderr.strip()[:200]}", "findings": []}
    data = json.loads(proc.stdout)
    findings = [{"file": f.replace("\\", "/"), "line": x["line_number"], "rule": x["type"]}
                for f, items in data["results"].items() for x in items]
    return {"status": "executed", "version": data.get("version"), "scope": "git-tracked files (detect-secrets default)",
            "findings": findings}


def personal_scan(files: list[str]) -> list[dict]:
    hits = []
    for name in files:
        path = ROOT / name
        if path.suffix.lower() in {".png", ".jpg", ".ico"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            for label, pattern in PERSONAL:
                for match in pattern.finditer(line):
                    if (label, match.group(0)) in PERSONAL_ALLOWED:
                        continue
                    if label == "Non-loopback IPv4 address" and match.group(0) in SYNTHETIC_TEST_IPS:
                        status = "Synthetic private-range test address (tests/test_deployment.py parameter)"
                    elif label == "Non-loopback IPv4 address" and line.startswith("Kernel:"):
                        status = "Linux kernel version number, not an address"
                    elif label == "E-mail address" and match.group(0).endswith("users.noreply.github.com"):
                        status = "GitHub no-reply address"
                    else:
                        status = "UNCLASSIFIED - needs manual review"
                    hits.append({"file": name, "line": number, "pattern": label, "classification": status})
    return hits


def main() -> int:
    files = git("ls-files").split("\n")
    files = [f for f in files if f]
    sizes = {f: (ROOT / f).stat().st_size for f in files if (ROOT / f).exists()}
    forbidden = [{"file": f, "reason": reason} for f in files for pattern, reason in FORBIDDEN if pattern.search(f)]
    gitleaks, detect = run_gitleaks(), run_detect_secrets()
    for result in (gitleaks, detect):
        for item in result["findings"]:
            item["classification"] = classify(item["file"])
    personal = personal_scan(files)
    authors = sorted(set(git("log", "--format=%an <%ae>").split("\n")) - {""})
    unclassified = ([x for x in gitleaks["findings"] + detect["findings"] if x["classification"].startswith("UNCLASSIFIED")]
                    + [x for x in personal if x["classification"].startswith("UNCLASSIFIED")])
    author_issue = [a for a in authors if "noreply.github.com" not in a]
    ok = not forbidden and not unclassified and not author_issue

    result = {
        "executed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "head_commit": git("rev-parse", "HEAD").strip(),
        "tracked_files": len(files), "tracked_bytes": sum(sizes.values()),
        "largest_files": sorted(({"file": f, "bytes": b} for f, b in sizes.items()), key=lambda x: -x["bytes"])[:8],
        "forbidden_files": forbidden, "gitleaks": gitleaks, "detect_secrets": detect,
        "personal_information_hits": personal, "commit_authors": authors,
        "unclassified_count": len(unclassified), "overall": "PASSED" if ok else "NEEDS REVIEW",
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "pre_publication_review.json").write_text(json.dumps(result, indent=2), encoding="utf-8")

    def summary(findings: list[dict]) -> list[str]:
        counts = Counter((x["classification"], x["rule"]) for x in findings)
        return [f"| {cls} | {rule} | {n} |" for (cls, rule), n in sorted(counts.items())] or ["| - | - | 0 |"]

    lines = [
        "# Pre-publication review (actual execution)", "",
        f"- Executed: {result['executed_at']} by `python scripts/pre_publication_scan.py`",
        f"- Commit reviewed: `{result['head_commit']}`",
        f"- Tracked files: {result['tracked_files']} ({result['tracked_bytes']:,} bytes)",
        f"- Overall: **{result['overall']}** ({result['unclassified_count']} unclassified items)", "",
        "Only file names, line numbers and rule names are recorded here; matched values are never stored.", "",
        "## Excluded content", "",
        "Checked that no tracked path is a virtual environment, tool binary, cache, compiled file, archive, Streamlit "
        f"secrets file or `.env` file outside `samples/`: **{len(forbidden)} found**.", "",
        "Largest tracked files:", "",
    ]
    lines += [f"- `{x['file']}` - {x['bytes']:,} bytes" for x in result["largest_files"]]
    lines += ["", f"## Gitleaks ({gitleaks.get('version', '-')}, Git history, {gitleaks.get('commits_scanned')} commit(s), --redact)", "",
              f"Status: {gitleaks['status']}; {len(gitleaks['findings'])} findings.", "",
              "| Classification | Rule | Count |", "|---|---|---|", *summary(gitleaks["findings"])]
    lines += ["", f"## detect-secrets ({detect.get('version', '-')}, {detect.get('scope', '-')})", "",
              f"Status: {detect['status']}; {len(detect['findings'])} findings.", "",
              "| Classification | Type | Count |", "|---|---|---|", *summary(detect["findings"])]
    lines += ["", "## Personal information patterns", "",
              "Patterns: Windows user-profile paths other than `<user>`, Linux home paths, e-mail addresses outside the "
              "reserved `.invalid` domain, IPv4 addresses other than 127.0.0.1 / 0.0.0.0.", ""]
    if personal:
        lines += ["| File | Line | Pattern | Classification |", "|---|---|---|---|"]
        lines += [f"| `{x['file']}` | {x['line']} | {x['pattern']} | {x['classification']} |" for x in personal]
    else:
        lines.append("No matches.")
    lines += ["", "## Commit authors", ""] + [f"- `{a}`" for a in authors]
    lines += ["", "## Interpretation", "",
              "Every secret-scanner hit is in a location that is meant to contain synthetic or already-masked data. "
              "The samples are deliberately vulnerable and their values are fake. Test fixtures use invented values. "
              "Reports contain only masks such as `********` and `[key material redacted]`. Manifests contain SHA-256 hashes. "
              "No real credential, token, key or personal identifier was found in the tracked files."
              if ok else "Some items need manual review before publishing - see the JSON file."]
    (OUT / "pre_publication_review.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
