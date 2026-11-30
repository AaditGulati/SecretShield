"""Rule-based remediation guidance, safe fix previews and verification.

Automatic replacement previews are produced ONLY for simple one-line
assignments that can be rewritten safely:

    Python:      NAME = "literal"          ->  NAME = os.getenv("NAME")
    Python:      os.getenv("NAME", "lit")  ->  os.getenv("NAME")
    JavaScript:  const name = "literal";   ->  const name = process.env.NAME;
    Any format:  commented-out credential  ->  comment line without the value

Everything else (dictionaries, function arguments, multi-line private keys,
config files) gets manual guidance. The original input is never modified;
fixes are applied to a copy held by the caller.
"""

from __future__ import annotations

import re
from collections import defaultdict

from models import Finding, ScanResult
from scanner import calculate_risk_score, generate_summary
from utils import env_var_name, file_extension

LANGUAGE_BY_EXT = {
    ".py": "python", ".js": "javascript", ".json": "json", ".env": "bash",
    ".yaml": "yaml", ".yml": "yaml", ".txt": "text",
}

DEFAULT_ENV_NAMES = {
    "SS001": "APP_PASSWORD", "SS002": "API_KEY", "SS003": "AUTH_TOKEN",
    "SS004": "PRIVATE_KEY_PATH", "SS005": "DATABASE_URL",
}

GUIDANCE = {
    "SS001": {
        "what": "A password written directly into the code as a fixed text value.",
        "why": "Source code is copied, shared and stored in version control. Every copy contains the password, and it stays in the Git history even after the line is changed.",
        "consequences": [
            "Unauthorized login to the database, admin panel or service.",
            "Data theft or modification using a legitimate account.",
            "The same password may be reused on other systems.",
        ],
        "fix": "Read the password at runtime from an environment variable (development) or a secret manager (production).",
        "guidance": [
            "Never commit .env files; add them to .gitignore and share a .env.example with empty values.",
            "Use a different password for every environment (dev, test, production).",
            "Fail clearly if the variable is missing instead of falling back to a default password.",
        ],
    },
    "SS002": {
        "what": "An API key or secret key stored as a literal value in the code.",
        "why": "API keys act like a password for a service. Automated bots search public repositories for keys within minutes of a push.",
        "consequences": [
            "Attackers can call the API as your application.",
            "Quota exhaustion or unexpected usage charges.",
            "Access to any data the key is allowed to read or change.",
        ],
        "fix": "Load the key from an environment variable or secret manager and restrict the key's permissions.",
        "guidance": [
            "Give each key the minimum permissions it needs (least privilege).",
            "Use separate keys for development and production.",
            "Keep keys on the server side; never ship them in browser JavaScript.",
        ],
    },
    "SS003": {
        "what": "An authentication, access, bearer or refresh token embedded in the code.",
        "why": "Whoever holds a token is treated as its owner. Hardcoded tokens are rarely rotated and often have broad scopes.",
        "consequences": [
            "Account or session takeover until the token expires or is revoked.",
            "Refresh tokens can be used to mint new access tokens for a long time.",
        ],
        "fix": "Obtain tokens at runtime through the proper login/OAuth flow, or read them from secure configuration.",
        "guidance": [
            "Prefer short-lived tokens and rotate long-lived ones regularly.",
            "Do not place tokens in source code, URLs or logs.",
        ],
    },
    "SS004": {
        "what": "A private-key block (the secret half of a key pair) inside the code.",
        "why": "A private key proves identity. It must exist only where it is needed and be protected by file permissions or a key vault.",
        "consequences": [
            "Impersonation of a server, user or signing identity.",
            "Decryption of traffic or data protected by the key.",
            "Signing of malicious code or tokens that others will trust.",
        ],
        "fix": "Move the key to a protected file or key-management service and load it by path or reference at runtime.",
        "guidance": [
            "Restrict key file permissions to the service account that needs it.",
            "Never paste keys into source files, tickets or chat messages.",
            "If the marker only appears in documentation or a string check, confirm no key material is present.",
        ],
    },
    "SS005": {
        "what": "A database connection string that includes a username and password.",
        "why": "The connection string alone is enough to connect to the database with the embedded account.",
        "consequences": [
            "Direct read/write access to application data.",
            "Possible deletion of data or privilege escalation inside the database.",
        ],
        "fix": "Read the whole connection string (or just the password) from secure configuration such as a DATABASE_URL environment variable.",
        "guidance": [
            "Use a dedicated database account with only the permissions the application needs.",
            "Restrict database network access so leaked credentials are harder to use.",
        ],
    },
}

IF_EXPOSED = [
    "Removing the value from the code is not enough: it remains in version-control history and in any copies already shared.",
    "Rotate or revoke the credential with the issuing service, then update the secure configuration.",
    "Review access logs for unexpected use while the credential was exposed.",
    "If the repository was public, assume the credential was seen by others.",
]

_PY_ASSIGN = re.compile(
    r"""^(?P<indent>\s*)(?P<name>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)(?P<ann>\s*:\s*[A-Za-z_][\w\[\]., ]*?)?\s*=\s*"""
    r"""[rRbBuU]?(?P<q>["'])(?P<val>[^"'\n]*)(?P=q)\s*(?P<comment>#.*)?$"""
)
_PY_ENV_DEFAULT = re.compile(
    r"""(?P<call>(?:os\.getenv|os\.environ\.get)\(\s*(?P<nq>["'])(?P<env>[A-Za-z_]\w*)(?P=nq))\s*,\s*(?P<q>["'])[^"'\n]*(?P=q)\s*\)"""
)
_JS_ASSIGN = re.compile(
    r"""^(?P<indent>\s*)(?P<decl>const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*"""
    r"""(?P<q>["'`])(?P<val>[^"'`\n]*)(?P=q)\s*;?\s*(?P<comment>//.*)?$"""
)
_COMMENT_START = re.compile(r"^(?P<indent>\s*)(?P<marker>#|//)")
_HAS_OS_IMPORT = re.compile(r"^\s*(?:import\s+os\b|from\s+os\s+import\b)", re.MULTILINE)


def _env_name(finding: Finding) -> str:
    if finding.variable_name:
        return env_var_name(finding.variable_name)
    return DEFAULT_ENV_NAMES[finding.rule_id]


def secure_example(finding: Finding) -> tuple[str, str]:
    """Return (language, example code) showing a secure replacement."""
    ext = file_extension(finding.filename)
    env = _env_name(finding)
    var = finding.variable_name.split(".")[-1] if finding.variable_name else env.lower()
    if not re.fullmatch(r"[A-Za-z_$][\w$]*", var):
        var = env.lower()
    if finding.rule_id == "SS004":
        if ext == ".js":
            return "javascript", (
                "const fs = require('fs');\n\n"
                "// Path to a protected key file, provided by the deployment environment\n"
                "const privateKey = fs.readFileSync(process.env.PRIVATE_KEY_PATH, 'utf8');"
            )
        return "python", (
            "import os\nfrom pathlib import Path\n\n"
            "# Path to a protected key file, provided by the deployment environment\n"
            'private_key = Path(os.environ["PRIVATE_KEY_PATH"]).read_text()'
        )
    if ext == ".js":
        return "javascript", f"const {var} = process.env.{env};"
    if ext == ".env":
        return "bash", (
            f"# .env stays on the local machine only (listed in .gitignore)\n{env}=\n\n"
            f"# Commit a .env.example file with empty values instead:\n# {env}="
        )
    if ext in (".yaml", ".yml"):
        return "yaml", (
            f"# Keep the value out of the file and inject it at deploy time\n"
            f"{var}: ${{{env}}}   # only if your config loader supports substitution"
        )
    if ext == ".json":
        return "python", (
            "# Remove the value from the JSON file and read it in code instead\n"
            f'import os\n\n{var} = os.getenv("{env}")'
        )
    return "python", f'import os\n\n{var} = os.getenv("{env}")'


def get_guidance(finding: Finding) -> dict:
    """Plain-language explanation and remediation for one finding."""
    base = GUIDANCE[finding.rule_id]
    language, example = secure_example(finding)
    return {
        "what": base["what"],
        "why": base["why"],
        "consequences": list(base["consequences"]),
        "fix": base["fix"],
        "example_language": language,
        "example": example,
        "guidance": list(base["guidance"]) + [
            "In production, environment variables must be provisioned securely "
            "(e.g. by the hosting platform or a secret manager such as a vault service)."
        ],
        "if_exposed": list(IF_EXPOSED),
        "env_var": _env_name(finding),
    }


def suggest_fix(source_code: str, finding: Finding) -> dict:
    """Return a safe single-line replacement preview for supported cases.

    Result keys: supported (bool), replacement (str | None), reason (str).
    The replacement never contains the original secret value.
    """
    lines = source_code.split("\n")
    if not 1 <= finding.line_number <= len(lines):
        return {"supported": False, "replacement": None, "reason": "Line no longer exists in this code."}
    line = lines[finding.line_number - 1].rstrip("\r")
    ext = file_extension(finding.filename)
    env = _env_name(finding)

    comment = _COMMENT_START.match(line)
    if comment and finding.rule_id != "SS004":
        return {
            "supported": True,
            "replacement": f"{comment.group('indent')}{comment.group('marker')} Credential removed. Load {env} from the environment instead.",
            "reason": "Commented-out credential: remove the value from the comment.",
        }
    if finding.rule_id == "SS004":
        return {"supported": False, "replacement": None,
                "reason": "Private keys span several lines. Move the key to a protected file manually."}

    if ext == ".py":
        match = _PY_ENV_DEFAULT.search(line)
        if match:
            return {"supported": True,
                    "replacement": line[: match.start()] + match.group("call") + ")" + line[match.end():],
                    "reason": "Remove the hardcoded fallback from the environment lookup."}
        match = _PY_ASSIGN.match(line)
        if match and match.group("name") == finding.variable_name:
            comment_text = f"  {match.group('comment')}" if match.group("comment") else ""
            return {"supported": True,
                    "replacement": f"{match.group('indent')}{match.group('name')}{match.group('ann') or ''} = os.getenv(\"{env}\"){comment_text}",
                    "reason": "Simple Python assignment: read the value from an environment variable."}
    if ext == ".js":
        match = _JS_ASSIGN.match(line)
        if match and match.group("name") == finding.variable_name:
            comment_text = f" {match.group('comment')}" if match.group("comment") else ""
            return {"supported": True,
                    "replacement": f"{match.group('indent')}{match.group('decl')} {match.group('name')} = process.env.{env};{comment_text}",
                    "reason": "Simple JavaScript declaration: read the value from process.env."}
    return {"supported": False, "replacement": None,
            "reason": "This pattern is not a simple one-line assignment. Apply the guidance manually."}


def _import_position(lines: list[str]) -> int:
    """Line index after shebang/comments, a module docstring and __future__ imports."""
    index = 0
    while index < len(lines) and (not lines[index].strip() or lines[index].lstrip().startswith("#")):
        index += 1
    if index < len(lines) and lines[index].lstrip().startswith(('"""', "'''")):
        quote = lines[index].lstrip()[:3]
        if lines[index].count(quote) >= 2:
            index += 1
        else:
            index += 1
            while index < len(lines) and quote not in lines[index]:
                index += 1
            index += 1
    while index < len(lines) and lines[index].startswith("from __future__"):
        index += 1
    return min(index, len(lines))


def apply_fixes(source_code: str, findings: list[Finding]) -> dict:
    """Apply all supported replacement previews to a COPY of the code.

    Returns {"code", "applied" (finding IDs), "manual" ([finding ID, reason])}.
    Lines containing more than one finding are left for manual review.
    """
    newline = "\r\n" if "\r\n" in source_code else "\n"
    lines = source_code.replace("\r\n", "\n").split("\n")
    per_line = defaultdict(list)
    for f in findings:
        per_line[f.line_number].append(f)

    applied, manual = [], []
    needs_os_import = False
    for line_no, line_findings in sorted(per_line.items()):
        if len(line_findings) > 1:
            manual += [[f.finding_id, "Several findings on one line; edit manually."] for f in line_findings]
            continue
        finding = line_findings[0]
        suggestion = suggest_fix(source_code, finding)
        if suggestion["supported"]:
            lines[line_no - 1] = suggestion["replacement"]
            applied.append(finding.finding_id)
            if "os.getenv" in suggestion["replacement"]:
                needs_os_import = True
        else:
            manual.append([finding.finding_id, suggestion["reason"]])

    code = "\n".join(lines)
    if needs_os_import and not _HAS_OS_IMPORT.search(code):
        lines.insert(_import_position(lines), "import os")
        code = "\n".join(lines)
    return {"code": code.replace("\n", newline), "applied": applied, "manual": manual}


def compare_scans(before: ScanResult, after: ScanResult) -> dict:
    """Compare findings before and after remediation.

    Findings are matched by rule ID + variable name (not line number, because
    edits shift lines). Unnamed findings are matched by rule ID in order.
    """
    groups_before, groups_after = defaultdict(list), defaultdict(list)
    for f in before.findings:
        groups_before[f.fingerprint].append(f)
    for f in after.findings:
        groups_after[f.fingerprint].append(f)

    resolved, remaining, new = [], [], []
    for key in sorted(set(groups_before) | set(groups_after)):
        b, a = groups_before.get(key, []), groups_after.get(key, [])
        matched = min(len(b), len(a))
        remaining += a[:matched]
        resolved += b[matched:]
        new += a[matched:]

    before_total, after_total = len(before.findings), len(after.findings)
    reduction = None if before_total == 0 else round((before_total - after_total) / before_total * 100, 1)
    if after_total == 0 and before_total > 0:
        status = ("No findings remain for the supported rules. This does not prove the code is "
                  "fully secure; review it manually and rotate any credential that was exposed.")
    elif after_total == 0:
        status = "No findings before or after remediation for the supported rules."
    elif new:
        status = "Some findings remain and new findings were introduced by the edits."
    else:
        status = "Some findings remain. Review the remaining items below."

    sort_key = lambda f: (f.line_number, f.rule_id)  # noqa: E731
    return {
        "before_total": before_total,
        "after_total": after_total,
        "resolved_count": len(resolved),
        "remaining_count": len(remaining),
        "new_count": len(new),
        "reduction_percent": reduction,
        "before_summary": generate_summary(before.findings),
        "after_summary": generate_summary(after.findings),
        "before_risk_score": calculate_risk_score(before.findings),
        "after_risk_score": calculate_risk_score(after.findings),
        "resolved": [f.to_dict() for f in sorted(resolved, key=sort_key)],
        "remaining": [f.to_dict() for f in sorted(remaining, key=sort_key)],
        "new": [f.to_dict() for f in sorted(new, key=sort_key)],
        "status": status,
        "matching_method": "rule ID + variable name (line-independent)",
    }
