"""SecretShield detection rules.

Detection is a deterministic, explainable two-part approach:

1. Name-based rules (SS001-SS003): a shared ASSIGNMENT pattern finds
   `name = "value"` / `"name": "value"` / `NAME=value` shapes. Each rule
   then has its own NAME regex deciding whether the variable name refers to
   a password, API key or token.
2. Value-shape rules (SS004-SS005): a regex recognises the value itself
   (a private-key header or a connection URI with embedded credentials),
   whatever variable it is assigned to.

All patterns use bounded quantifiers and are applied line by line to keep
matching fast and predictable (no catastrophic backtracking).
"""

from __future__ import annotations

import re

from models import Rule

# ---------------------------------------------------------------------------
# Rule metadata
# ---------------------------------------------------------------------------

RULES: dict[str, Rule] = {
    "SS001": Rule(
        rule_id="SS001",
        vulnerability_type="Hardcoded Password",
        description="A password is assigned as a literal value in the source code.",
        default_severity="HIGH",
        security_risk=(
            "Anyone who can read the code (teammates, a public repository, a leaked "
            "archive) can log in with this password and access the protected system."
        ),
        remediation_hint="Load the password from an environment variable or a secret manager.",
    ),
    "SS002": Rule(
        rule_id="SS002",
        vulnerability_type="Hardcoded API Key",
        description="An API key or secret key is assigned as a literal value in the source code.",
        default_severity="HIGH",
        security_risk=(
            "An exposed API key lets others call the service as your application, "
            "which can cause data exposure, quota abuse or unexpected charges."
        ),
        remediation_hint="Read the key from an environment variable and rotate the exposed key.",
    ),
    "SS003": Rule(
        rule_id="SS003",
        vulnerability_type="Hardcoded Authentication Token",
        description="An authentication, access, bearer or refresh token is embedded in the source code.",
        default_severity="MEDIUM",
        security_risk=(
            "A leaked token lets an attacker act as the token's owner until it "
            "expires or is revoked. Long-lived tokens give attackers more time."
        ),
        remediation_hint="Obtain tokens at runtime or from secure configuration, never as literals.",
    ),
    "SS004": Rule(
        rule_id="SS004",
        vulnerability_type="Private Key Material",
        description="A private-key block marker was found in the source code.",
        default_severity="HIGH",
        security_risk=(
            "A private key proves identity. Anyone holding it can impersonate the "
            "server or user, decrypt protected data or sign malicious content."
        ),
        remediation_hint="Store private keys outside the codebase (key vault or protected file) and reissue the key.",
    ),
    "SS005": Rule(
        rule_id="SS005",
        vulnerability_type="Database Connection String with Credentials",
        description="A database connection URI contains an embedded username and password.",
        default_severity="HIGH",
        security_risk=(
            "The connection string gives direct database access. An attacker could "
            "read, modify or delete application data."
        ),
        remediation_hint="Read the full connection string from secure configuration (e.g. DATABASE_URL).",
    ),
}

# Rule priority when two rules match the same value on the same line:
# value-shape rules are more specific than name-based rules.
RULE_PRIORITY = {"SS004": 0, "SS005": 1, "SS002": 2, "SS003": 3, "SS001": 4}

# ---------------------------------------------------------------------------
# Shared assignment pattern (used by SS001-SS003)
# ---------------------------------------------------------------------------

_NAME = r"[A-Za-z_][\w.\-]{0,79}"
_ANNOTATION = r"(?:\s*:\s*[A-Za-z_][\w\[\]., ]{0,40}?)?"   # optional Python type hint
_OPERATOR = r"\s*(?P<op>=(?![=>])|:(?![:=]))\s*"
_STRING_PREFIX = r"(?P<prefix>[rRbBuUfF]{0,2})"
_QUOTED_VALUE = r"""(?:"(?P<dq>[^"\n]{0,500})"|'(?P<sq>[^'\n]{0,500})'|`(?P<bq>[^`\n]{0,500})`)"""
_BARE_VALUE = r"""(?P<bare>[^\s#'"`,;=][^\s#'"`,;]{0,499})"""

# Name either quoted on both sides ("db_password": ...) or bare (DB_PASSWORD = ...).
_NAME_PART = (
    r"(?:(?P<nq>[\"'])(?P<qname>" + _NAME + r")(?P=nq)"
    r"|(?<![\w.\-\"'$])(?P<name>" + _NAME + r"))"
)

ASSIGNMENT_QUOTED = re.compile(
    _NAME_PART + _ANNOTATION + _OPERATOR + _STRING_PREFIX + _QUOTED_VALUE
)
# Config formats (.env, .yaml, .yml, .txt) also allow unquoted values: API_KEY=abc
ASSIGNMENT_BARE = re.compile(_NAME_PART + _OPERATOR + _BARE_VALUE)

# Python environment lookups with a hardcoded fallback:
#   os.getenv("DB_PASSWORD", "fallback")   os.environ.get("API_KEY", "fallback")
ENV_DEFAULT = re.compile(
    r"""(?:os\.getenv|os\.environ\.get)\(\s*["'](?P<name>[A-Za-z_][\w]{0,79})["']\s*,\s*"""
    + _QUOTED_VALUE
)

FORMATS_WITH_BARE_VALUES = (".env", ".yaml", ".yml", ".txt")

# ---------------------------------------------------------------------------
# Name regexes for SS001-SS003 (applied to the lowercased variable name)
# ---------------------------------------------------------------------------

NAME_RULES: list[tuple[str, re.Pattern]] = [
    # SS001: password, passwd, passphrase, db_password, adminPassword ...
    ("SS001", re.compile(r"pass(?:word|wd|phrase)")),
    # SS002: api_key, apiKey, access_key, secret_key, client_secret, service_api_key ...
    ("SS002", re.compile(r"api[_\-]?key|access[_\-]?key|secret[_\-]?key|client[_\-]?secret|private[_\-]?api")),
    # SS003: auth_token, access_token, bearer_token, refresh_token, api_token, GITHUB_TOKEN ...
    ("SS003", re.compile(r"(?:auth|access|bearer|refresh|api|session|id)[_\-]?token|(?:^|[_\-.])token$")),
]

# Names ending like this describe *metadata about* a credential, not the
# credential itself (e.g. PASSWORD_MIN_LENGTH, API_KEY_HEADER, DB_PASSWORD_FILE).
NON_SECRET_NAME_SUFFIXES = (
    "url", "uri", "path", "file", "dir", "field", "label", "hint", "length", "len",
    "policy", "prompt", "regex", "pattern", "message", "msg", "text", "placeholder",
    "type", "name", "header", "env", "var", "variable", "format", "expiry", "ttl",
    "timeout", "count", "enabled", "required", "min", "max", "help", "title",
)

# ---------------------------------------------------------------------------
# SS003 extra pattern: literal "Bearer <token>" strings (e.g. HTTP headers)
# ---------------------------------------------------------------------------

BEARER_LITERAL = re.compile(
    r"""["'`]Bearer\s+(?P<value>[A-Za-z0-9\-._~+/]{8,500}=*)["'`]""", re.IGNORECASE
)

# ---------------------------------------------------------------------------
# SS004: private-key block markers
# ---------------------------------------------------------------------------

PRIVATE_KEY_HEADER = re.compile(
    r"-----BEGIN (?P<kind>(?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----"
)
# Base64-looking body text (on the same line after a literal "\n", or on the next line)
KEY_BODY = re.compile(r"^(?:\\n|\s)*(?P<body>[A-Za-z0-9+/=]{16,})")

# ---------------------------------------------------------------------------
# SS005: connection URIs with embedded credentials
# ---------------------------------------------------------------------------

CONNECTION_STRING = re.compile(
    r"(?P<scheme>(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|oracle)"
    r"(?:\+[a-z0-9]{1,20})?)://"
    r"(?P<user>[^\s:/@'\"`]{0,100}):(?P<password>[^\s@/'\"`]{1,200})@(?P<host>[^\s/:'\"`?]{1,200})",
    re.IGNORECASE,
)
LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]", "::1")

# ---------------------------------------------------------------------------
# False-positive filtering
# ---------------------------------------------------------------------------

NULL_LIKE = {"none", "null", "nil", "undefined", "true", "false"}

# Values in these shapes are IGNORED (no finding): they are references or
# instructions, not credentials.
_IGNORED_VALUE_PATTERNS = [
    re.compile(r"^\$[A-Z_][A-Z0-9_]*$"),                      # $VAR (upper-case only)
    re.compile(r"^\$\{[^}]{1,100}\}$"),                       # ${VAR} or ${VAR:-x}
    re.compile(r"^%[A-Za-z_][\w]*%$"),                        # %VAR% (Windows)
    re.compile(r"^\{\{.{0,100}\}\}$"),                        # {{ template }}
    re.compile(r"^\{[A-Za-z_][\w.]*\}$"),                     # {placeholder}
    re.compile(r"^<[^<>]{1,100}>$"),                          # <YOUR_API_KEY>
    re.compile(r"^[*xX\u2022.#\-_]{3,}$"),                    # ****, xxxx, ....
    re.compile(r"^(?:your|insert|enter|replace|put)(?:[\s_\-].*|$)", re.IGNORECASE),  # your_api_key_here
    re.compile(r".*[\s_\-]here$", re.IGNORECASE),             # token-goes-here
]
# An all-caps name containing a credential word is an env-var NAME, not a value.
ENV_VAR_NAME_VALUE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_CREDENTIAL_WORDS = ("PASSWORD", "PASSWD", "KEY", "TOKEN", "SECRET")

# Values in this list are REPORTED with LOW confidence: they look like
# examples, but default credentials such as "changeme" are a real risk.
WEAK_PLACEHOLDER_VALUES = {
    "password", "passwd", "pass", "changeme", "change_me", "secret", "admin",
    "root", "test", "example", "sample", "dummy", "default", "demo", "123456",
    "12345678", "qwerty", "letmein", "abc123", "token", "apikey", "api_key",
}


def is_ignored_value(value: str) -> str | None:
    """Return a reason if the value should be ignored, otherwise None."""
    stripped = value.strip()
    if not stripped:
        return "empty value"
    if stripped.lower() in NULL_LIKE:
        return "null or boolean value"
    for pattern in _IGNORED_VALUE_PATTERNS:
        if pattern.match(stripped):
            return "placeholder or variable reference"
    if ENV_VAR_NAME_VALUE.match(stripped) and any(w in stripped for w in _CREDENTIAL_WORDS):
        return "environment variable name"
    return None


def has_non_secret_suffix(name: str) -> bool:
    """True for names such as PASSWORD_MIN_LENGTH or apiKeyHeader."""
    lowered = name.lower().rstrip("_-.")
    return any(lowered.endswith(suffix) for suffix in NON_SECRET_NAME_SUFFIXES)


def match_name_rule(name: str) -> str | None:
    """Return the rule ID whose name regex matches, or None."""
    if has_non_secret_suffix(name):
        return None
    lowered = name.lower()
    for rule_id, pattern in NAME_RULES:
        if pattern.search(lowered):
            return rule_id
    return None
