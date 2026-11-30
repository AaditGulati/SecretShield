"""Deployment mode for SecretShield.

Two modes exist:

* Local mode (full features): paste code, upload a file and edit the corrected-code
  workspace. Intended for ``python -m streamlit run app.py --server.address 127.0.0.1``.
* Public demo mode: only the predefined synthetic samples bundled in ``samples/`` can be
  scanned. Pasting, uploading and free-text editing are disabled, so a hosted copy of
  the app never receives source code from visitors.

The decision is fail-safe: public demo mode is used when *any* signal says the app is
not a private local session. Local mode cannot be forced by a visitor.
"""

from __future__ import annotations

import os
from typing import Mapping, Optional

PUBLIC_DEMO_ENV = "SECRETSHIELD_PUBLIC_DEMO"
TRUE_VALUES = {"1", "true", "yes", "on"}
COMMUNITY_CLOUD_ROOT = "/mount/src/"
COMMUNITY_CLOUD_HOME = "/home/adminuser"
COMMUNITY_CLOUD_HOSTNAME = "streamlit"


def public_demo_requested(environ: Mapping[str, str]) -> bool:
    return environ.get(PUBLIC_DEMO_ENV, "").strip().lower() in TRUE_VALUES


def running_on_community_cloud(environ: Mapping[str, str], paths: tuple[str, ...]) -> bool:
    # /mount/src is a symlink on Community Cloud, so callers pass unresolved paths.
    if any(p.replace("\\", "/").startswith(COMMUNITY_CLOUD_ROOT) for p in paths if p):
        return True
    return (environ.get("HOME") == COMMUNITY_CLOUD_HOME
            or environ.get("HOSTNAME") == COMMUNITY_CLOUD_HOSTNAME)


def is_public_demo(environ: Optional[Mapping[str, str]] = None, paths: Optional[tuple[str, ...]] = None,
                   client_ip: Optional[str] = None) -> bool:
    """Return True unless every signal indicates a private local session.

    ``client_ip`` is Streamlit's ``st.context.ip_address``, which is None for loopback
    clients (127.0.0.1 / ::1). Any other value means the server is reachable from
    another machine, so the full input features are withheld.
    """
    environ = os.environ if environ is None else environ
    if paths is None:
        paths = (os.path.abspath(__file__), os.getcwd())
    return (public_demo_requested(environ)
            or running_on_community_cloud(environ, paths)
            or client_ip is not None)


def mode_label(public: bool) -> str:
    return "Public demo mode" if public else "Local mode"


LOCAL_PRIVACY = (
    "Local mode: code is processed in memory by the SecretShield server running on this computer "
    "(127.0.0.1). It is never executed, never written to disk and never sent to external services. "
    "Usage telemetry is disabled in .streamlit/config.toml."
)

PUBLIC_PRIVACY = (
    "Public demo mode: this copy runs on a Streamlit Community Cloud server (hosted in the United States), "
    "not on your computer. To keep that safe it accepts no code from visitors - pasting, uploading and "
    "editing are disabled, and only the built-in synthetic samples (fake, non-functional credentials) are "
    "scanned on the server. The hosting platform enables its own usage statistics and request handling; "
    "SecretShield itself stores nothing and makes no outbound requests. Run SecretShield locally to scan your own code."
)
