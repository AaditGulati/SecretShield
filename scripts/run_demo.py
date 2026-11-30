"""Run the CLI on every synthetic sample and save the genuine output.

    python scripts/run_demo.py

Writes evidence/scan_results/cli_<sample>.txt (terminal text) and
evidence/scan_results/<sample>_scan.json (sanitized JSON via --output).
"""

from __future__ import annotations

import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evidence" / "scan_results"
SAMPLES = [
    "vulnerable_sample.py", "secure_sample.py", "mixed_sample.py",
    "false_positive_sample.py", "vulnerable_config.json", "vulnerable_config.env",
]


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for name in SAMPLES:
        stem = name.replace(".", "_")
        json_path = OUT / f"{stem}_scan.json"
        args = ["cli.py", "scan", f"samples/{name}", "--output", json_path.relative_to(ROOT).as_posix()]
        completed = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, timeout=60)
        header = (f"# Command: python {' '.join(args)}\n"
                  f"# Executed: {datetime.now().astimezone().isoformat(timespec='seconds')}\n"
                  f"# Exit code: {completed.returncode} (0 = no findings, 1 = findings, 2 = error)\n\n")
        (OUT / f"cli_{stem}.txt").write_text(header + completed.stdout + completed.stderr, encoding="utf-8")
        print(f"{name}: exit {completed.returncode}")
        if completed.returncode not in (0, 1):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
