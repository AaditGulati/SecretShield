"""Shared helpers for the browser test and screenshot scripts.

Starts the real Streamlit app on 127.0.0.1 as a subprocess, waits for the
health endpoint (bounded), and provides small Playwright helpers that use
visible labels and roles.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
VIEWPORT = {"width": 1440, "height": 1000}


def find_free_port(preferred: int = 8501) -> int:
    for port in [preferred] + list(range(8502, 8600)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            if sock.connect_ex(("127.0.0.1", port)) != 0:
                return port
    raise RuntimeError("No free local port found between 8501 and 8599.")


class StreamlitServer:
    """Context manager that runs `streamlit run app.py` bound to localhost."""

    def __init__(self, log_path: Path, port: int | None = None, timeout: float = 90.0, env: dict | None = None):
        self.port = port or find_free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.log_path = log_path
        self.timeout = timeout
        self.env = env
        self.process: subprocess.Popen | None = None
        self._log = None

    def __enter__(self) -> "StreamlitServer":
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log = self.log_path.open("w", encoding="utf-8")
        command = [
            sys.executable, "-m", "streamlit", "run", "app.py",
            "--server.address", "127.0.0.1", "--server.port", str(self.port),
            "--server.headless", "true", "--browser.gatherUsageStats", "false",
        ]
        prefix = "".join(f"{k}={v} " for k, v in (self.env or {}).items())
        self._log.write(f"$ {prefix}{' '.join(command[1:])}\n")
        self._log.flush()
        env = {**os.environ, **self.env} if self.env else None
        self.process = subprocess.Popen(command, cwd=ROOT, stdout=self._log, stderr=subprocess.STDOUT, env=env)
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"Streamlit exited early (code {self.process.returncode}); see {self.log_path}")
            try:
                with urllib.request.urlopen(f"{self.url}/_stcore/health", timeout=2) as response:
                    if response.status == 200 and response.read().strip() == b"ok":
                        return self
            except OSError:
                pass
            time.sleep(0.5)
        self.__exit__(None, None, None)
        raise RuntimeError(f"Streamlit did not become ready within {self.timeout:.0f}s")

    def __exit__(self, *exc) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill()
        if self._log:
            self._log.close()
            redact_home(self.log_path)


def redact_home(path: Path) -> int:
    """Replace the user's home-folder path (it contains the account name) in a saved log."""
    home = str(Path.home())
    text = path.read_text(encoding="utf-8")
    count = sum(text.count(v) for v in {home, home.replace("\\", "/")})
    if count:
        text = text.replace(home, "<home>").replace(home.replace("\\", "/"), "<home>")
        text += f"\n[{count} occurrence(s) of the user's home-folder path replaced with <home> when the log was saved]\n"
        path.write_text(text, encoding="utf-8")
    return count


# ---------------------------------------------------------------------------
# Playwright helpers
# ---------------------------------------------------------------------------

def wait_idle(page, settle_ms: int = 400, timeout_ms: int = 20000) -> None:
    """Wait until Streamlit has finished the current script run."""
    page.wait_for_timeout(settle_ms)
    page.wait_for_function(
        """() => {
            const app = document.querySelector('[data-testid="stApp"]');
            const state = app ? app.getAttribute('data-test-script-state') : null;
            return state !== 'running';
        }""",
        timeout=timeout_ms,
    )
    page.wait_for_timeout(250)


def open_app(page, url: str) -> None:
    page.goto(url, wait_until="domcontentloaded")
    page.get_by_text("SecretShield", exact=True).first.wait_for(timeout=30000)
    wait_idle(page, settle_ms=800)


def navigate(page, label: str) -> None:
    sidebar = page.locator('[data-testid="stSidebar"]')
    sidebar.get_by_text(label, exact=True).click()
    wait_idle(page)
    page.locator(".ss-page-title, .ss-hero").first.wait_for(timeout=15000)


def click_button(page, name: str) -> None:
    page.get_by_role("button", name=name).first.click()
    wait_idle(page)


def textbox(page, name: str):
    """Exact text box lookup. get_by_label() does substring matching and also
    hits e.g. the 'Scan Source Code' nav radio and widget help buttons."""
    return page.get_by_role("textbox", name=name, exact=True)


def metric_value(page, label: str) -> str:
    metric = page.locator('[data-testid="stMetric"]').filter(has_text=label).first
    return metric.locator('[data-testid="stMetricValue"]').inner_text().strip()


def main_text(page) -> str:
    return page.locator('[data-testid="stMain"], section.main').first.inner_text()
