"""Data structures used by the SecretShield engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

SEVERITY_LEVELS = ("HIGH", "MEDIUM", "LOW")
CONFIDENCE_LEVELS = ("HIGH", "MEDIUM", "LOW")


@dataclass(frozen=True)
class Rule:
    """A documented detection rule and its explanation text."""

    rule_id: str
    vulnerability_type: str
    description: str
    default_severity: str
    security_risk: str
    remediation_hint: str
    cwe_reference: str = "CWE-798"


@dataclass
class Finding:
    """One detected occurrence of a potential hardcoded secret.

    The raw secret value is never stored in a Finding. `span` holds the
    character positions of the value inside its line so the UI can mask the
    original code; it is excluded from every export because its length would
    reveal the secret's length.
    """

    finding_id: str
    rule_id: str
    vulnerability_type: str
    filename: str
    line_number: int
    column: int
    severity: str
    confidence: str
    masked_secret: str
    description: str
    security_risk: str
    remediation_hint: str
    cwe_reference: str
    variable_name: str = ""
    context_note: str = ""
    span: tuple[int, int] = field(default=(0, 0), repr=False, compare=False)

    EXPORT_FIELDS = (
        "finding_id", "rule_id", "vulnerability_type", "filename", "line_number",
        "column", "severity", "confidence", "masked_secret", "description",
        "security_risk", "remediation_hint", "cwe_reference", "variable_name",
        "context_note",
    )

    def to_dict(self) -> dict:
        """Sanitized dictionary for JSON/HTML export (no raw value, no span)."""
        return {name: getattr(self, name) for name in self.EXPORT_FIELDS}

    @property
    def fingerprint(self) -> str:
        """Line-independent identity used to match findings before and after
        remediation (rule + variable name). Contains no secret material."""
        return f"{self.rule_id}:{self.variable_name.lower()}"


@dataclass
class ScanResult:
    """Findings for one scanned input plus non-sensitive metadata."""

    filename: str
    findings: list[Finding]
    lines_scanned: int
    warnings: list[str] = field(default_factory=list)
    scanned_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    )

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "scanned_at": self.scanned_at,
            "lines_scanned": self.lines_scanned,
            "warnings": list(self.warnings),
            "findings": [f.to_dict() for f in self.findings],
        }
