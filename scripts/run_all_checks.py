"""Reproduce the complete SecretShield validation and evidence workflow.

    python scripts/run_all_checks.py            # everything
    python scripts/run_all_checks.py --skip-browser

Steps: dependency check -> pytest -> CLI scans -> tool comparison ->
start the app on 127.0.0.1 -> browser test -> screenshots -> stop the app ->
public demo mode pre-check -> evaluation -> diagrams -> technical evidence ->
evidence index -> summary.

Each step runs as a subprocess with a timeout; its output is saved in
evidence/logs/run_all_checks/. Only the Streamlit process started by this
script is stopped. Exit code is 1 when a mandatory step fails.
"""

from __future__ import annotations

import argparse
import json
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from browser_helpers import EVIDENCE, ROOT, StreamlitServer  # noqa: E402

LOGS = EVIDENCE / "logs" / "run_all_checks"
PY = sys.executable


class Runner:
    def __init__(self):
        self.results: list[dict] = []

    def run(self, name: str, args: list[str], timeout: int, mandatory: bool = True, log_name: str | None = None,
            ok_codes: tuple[int, ...] = (0,)) -> bool:
        LOGS.mkdir(parents=True, exist_ok=True)
        log_path = LOGS / f"{log_name or name}.txt"
        started = time.monotonic()
        print(f"[run_all_checks] {name} ...", flush=True)
        try:
            completed = subprocess.run([PY, *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                                       errors="replace", timeout=timeout)
            output, code = completed.stdout + completed.stderr, completed.returncode
        except subprocess.TimeoutExpired as exc:
            output, code = f"{exc.stdout or ''}{exc.stderr or ''}\nTIMEOUT after {timeout}s", -1
        seconds = round(time.monotonic() - started, 1)
        header = f"$ python {' '.join(args)}\n# executed {datetime.now().astimezone().isoformat(timespec='seconds')} | exit {code} | {seconds}s\n\n"
        log_path.write_text(header + output, encoding="utf-8")
        passed = code in ok_codes
        self.results.append({"step": name, "command": f"python {' '.join(args)}", "exit_code": code, "seconds": seconds,
                             "status": "PASSED" if passed else ("FAILED" if mandatory else "FAILED (optional)"),
                             "mandatory": mandatory, "log": log_path.relative_to(ROOT).as_posix()})
        print(f"[run_all_checks] {name}: {'ok' if passed else 'FAILED'} (exit {code}, {seconds}s)", flush=True)
        return passed

    def record(self, name: str, status: str, detail: str, mandatory: bool = True) -> None:
        self.results.append({"step": name, "command": "-", "exit_code": None, "seconds": 0, "status": status,
                             "mandatory": mandatory, "log": detail})


def dependency_versions() -> str:
    freeze = subprocess.run([PY, "-m", "pip", "freeze"], capture_output=True, text=True, timeout=120).stdout
    lines = [f"# Recorded {datetime.now().astimezone().isoformat(timespec='seconds')} by scripts/run_all_checks.py",
             f"Python: {sys.version.split()[0]} ({sys.executable})", f"Platform: {platform.platform()}", ""]
    gitleaks = ROOT / "tools" / "gitleaks" / ("gitleaks.exe" if sys.platform == "win32" else "gitleaks")
    gitleaks = gitleaks if gitleaks.exists() else (Path(shutil.which("gitleaks")) if shutil.which("gitleaks") else None)
    if gitleaks:
        version = subprocess.run([str(gitleaks), "version"], capture_output=True, text=True, timeout=30).stdout.strip()
        lines.append(f"Gitleaks: {version} ({gitleaks.relative_to(ROOT) if gitleaks.is_relative_to(ROOT) else gitleaks})")
    else:
        lines.append("Gitleaks: not installed")
    lines += ["", "pip freeze:", freeze.strip()]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-browser", action="store_true", help="skip browser test and screenshots")
    args = parser.parse_args()
    started = datetime.now().astimezone()
    runner = Runner()

    versions = dependency_versions()
    (EVIDENCE / "logs" / "dependency_versions.txt").write_text(versions, encoding="utf-8")
    required = ["streamlit", "pytest", "playwright"]
    missing = [name for name in required if f"{name}==" not in versions.lower()]
    runner.record("Verify dependencies", "PASSED" if not missing else "FAILED",
                  "evidence/logs/dependency_versions.txt" + (f" (missing: {', '.join(missing)})" if missing else ""))

    runner.run("Unit and integration tests (pytest)", ["-m", "pytest", "-v"], 600, log_name="pytest")
    shutil.copyfile(LOGS / "pytest.txt", EVIDENCE / "test_results" / "pytest_latest.txt")
    runner.run("Security tests (pytest tests/test_security.py)", ["-m", "pytest", "tests/test_security.py", "-v"], 300, log_name="pytest_security")
    shutil.copyfile(LOGS / "pytest_security.txt", EVIDENCE / "test_results" / "pytest_security_latest.txt")
    runner.run("CLI scans of all synthetic samples", ["scripts/run_demo.py"], 300, log_name="cli_scans")
    runner.run("Existing-tool comparison", ["scripts/compare_tools.py"], 600, mandatory=False, log_name="compare_tools")

    if args.skip_browser:
        runner.record("Browser test and screenshots", "SKIPPED", "--skip-browser given", mandatory=False)
    else:
        try:
            with StreamlitServer(EVIDENCE / "logs" / "streamlit_server_run_all_checks.log") as server:
                runner.record("Start localhost application", "PASSED", f"{server.url} healthy (pid {server.process.pid})")
                runner.run("Browser test (25-step Playwright journey)", ["scripts/browser_test.py", "--url", server.url], 900, log_name="browser_test")
                runner.run("Application screenshots (SS_01-SS_28)", ["scripts/capture_screenshots.py", "--url", server.url], 900, log_name="screenshots")
            runner.record("Stop localhost application", "PASSED", "process started by this script terminated")
        except RuntimeError as exc:
            runner.record("Start localhost application", "FAILED", str(exc))
        runner.run("Public demo mode pre-check (17-step journey, DEP_01-DEP_12)", ["scripts/deployment_test.py", "--local"], 900,
                   log_name="deployment_precheck")

    runner.run("Evaluation metrics", ["scripts/evaluate.py"], 300, log_name="evaluate")
    runner.run("Diagrams", ["scripts/build_diagrams.py"], 60, log_name="diagrams")
    runner.run("Technical evidence (TECH_01-TECH_21)", ["scripts/build_tech_evidence.py"], 600, log_name="tech_evidence")
    runner.run("Evidence index, image validation and gallery", ["scripts/build_evidence_index.py"], 300, log_name="evidence_index")

    finished = datetime.now().astimezone()
    failed = [r for r in runner.results if r["mandatory"] and r["status"] not in ("PASSED",)]
    summary = {"started": started.isoformat(timespec="seconds"), "finished": finished.isoformat(timespec="seconds"),
               "overall": "PASSED" if not failed else "FAILED", "steps": runner.results}
    evaluation = EVIDENCE / "test_results" / "evaluation_results.json"
    if evaluation.exists():
        data = json.loads(evaluation.read_text(encoding="utf-8"))
        summary["evaluation"] = {k: data["all_findings"][k] for k in ("tp", "fp", "fn", "precision", "recall", "f1")}
        summary["tests"] = data.get("tests", {})
    (EVIDENCE / "test_results" / "run_all_checks_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    lines = ["# run_all_checks.py - final verification summary", "",
             f"- Started: {summary['started']}", f"- Finished: {summary['finished']}", f"- Overall: **{summary['overall']}**", "",
             "| Step | Status | Exit | Seconds | Log / detail |", "|---|---|---|---|---|"]
    lines += [f"| {r['step']} | {r['status']} | {r['exit_code'] if r['exit_code'] is not None else '-'} | {r['seconds']} | `{r['log']}` |"
              for r in runner.results]
    if "evaluation" in summary:
        e = summary["evaluation"]
        lines += ["", f"Detection (all findings): TP {e['tp']}, FP {e['fp']}, FN {e['fn']}, precision {e['precision']}, "
                      f"recall {e['recall']}, F1 {e['f1']}"]
    for key, label in (("pytest", "pytest"), ("browser", "Browser journey")):
        t = summary.get("tests", {}).get(key)
        if t:
            lines.append(f"{label}: {t['passed']} passed, {t['failed']} failed of {t['total']}")
    (EVIDENCE / "test_results" / "run_all_checks_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    # Refresh the index so it also lists the summary written above.
    subprocess.run([PY, "scripts/build_evidence_index.py"], cwd=ROOT, capture_output=True, timeout=300)
    print("\n".join(lines))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
