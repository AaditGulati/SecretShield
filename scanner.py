"""SecretShield core scanning engine.

Public functions (used by the CLI, the Streamlit app and the tests):

    scan_text(source_code, filename)  -> ScanResult
    scan_file(file_path)              -> ScanResult
    generate_summary(findings)        -> dict
    calculate_risk_score(findings)    -> int
    mask_source(source_code, findings)-> str

The scanner reads input as plain text and matches regular expressions line
by line. It never imports, compiles or executes the scanned code, and it
never stores the raw secret value in its results.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import rules
from models import Finding, ScanResult
from utils import (
    MASK,
    MAX_LINE_LENGTH,
    ScanError,
    read_text_file,
    safe_filename,
    shannon_entropy,
    validate_extension,
    validate_text_size,
)

__version__ = "1.0.0"

SEVERITY_WEIGHTS = {"HIGH": 25, "MEDIUM": 10, "LOW": 3}
RISK_SCORE_FORMULA = "min(100, 25 x HIGH + 10 x MEDIUM + 3 x LOW)"
COMMENT_PREFIXES = ("#", "//", "/*", "*")
_DOWNGRADE = {"HIGH": "MEDIUM", "MEDIUM": "LOW", "LOW": "LOW"}
_BASE64_LINE = re.compile(r"[A-Za-z0-9+/=]+")


@dataclass
class _Candidate:
    """Internal match before deduplication. `value` is only used for the
    confidence decision and is discarded when the Finding is created."""

    rule_id: str
    line_number: int
    start: int
    end: int
    value: str
    variable_name: str
    severity: str
    confidence: str
    masked: str
    note: str = ""


# ---------------------------------------------------------------------------
# Confidence
# ---------------------------------------------------------------------------

def _confidence(value: str, is_comment: bool) -> tuple[str, str]:
    """Confidence describes how strong the evidence is (not the impact).

    LOW    - well-known example/default value, very short value or prose
    HIGH   - at least 8 characters and Shannon entropy >= 3.0 bits/char
    MEDIUM - everything else
    A match inside a comment is downgraded by one level.
    """
    stripped = value.strip()
    notes = []
    if stripped.lower() in rules.WEAK_PLACEHOLDER_VALUES:
        level = "LOW"
        notes.append("value looks like a common example or default credential")
    elif len(stripped) < 6:
        level = "LOW"
        notes.append("very short value")
    elif stripped.count(" ") >= 3:
        level = "LOW"
        notes.append("value looks like ordinary text")
    elif len(stripped) >= 8 and shannon_entropy(stripped) >= 3.0:
        level = "HIGH"
    else:
        level = "MEDIUM"
    if is_comment:
        level = _DOWNGRADE[level]
        notes.append("found in a commented-out line (still exposed in the file)")
    return level, "; ".join(notes)


def _is_comment(line: str) -> bool:
    return line.lstrip().startswith(COMMENT_PREFIXES)


def _quoted_group(match) -> str:
    for group in ("dq", "sq", "bq"):
        if match.group(group) is not None:
            return group
    return ""


def _find_variable_name(line: str, position: int) -> str:
    """Name of the closest `name =` / `"name":` before `position`, if any."""
    best = ""
    for match in rules.ASSIGNMENT_QUOTED.finditer(line[:position] + '""'):
        best = match.group("qname") or match.group("name") or best
    if not best:
        for match in rules.ASSIGNMENT_BARE.finditer(line[:position] + "x"):
            best = match.group("qname") or match.group("name") or best
    return best


# ---------------------------------------------------------------------------
# Per-line detection
# ---------------------------------------------------------------------------

def _name_based(line: str, line_no: int, ext: str, is_comment: bool) -> list[_Candidate]:
    """SS001-SS003: credential-named variables assigned literal values."""
    found: list[_Candidate] = []

    def add(rule_id: str, name: str, value: str, start: int, end: int, note: str = "") -> None:
        if rules.is_ignored_value(value):
            return
        confidence, conf_note = _confidence(value, is_comment)
        found.append(_Candidate(
            rule_id=rule_id, line_number=line_no, start=start, end=end, value=value,
            variable_name=name, severity=rules.RULES[rule_id].default_severity,
            confidence=confidence, masked=MASK,
            note="; ".join(n for n in (note, conf_note) if n),
        ))

    for match in rules.ASSIGNMENT_QUOTED.finditer(line):
        name = match.group("qname") or match.group("name")
        rule_id = rules.match_name_rule(name)
        if not rule_id:
            continue
        group = _quoted_group(match)
        value = match.group(group)
        if "{" in value and ("f" in match.group("prefix").lower() or group == "bq"):
            continue  # f-string / template literal built at runtime
        add(rule_id, name, value, *match.span(group))

    if ext in rules.FORMATS_WITH_BARE_VALUES:
        for match in rules.ASSIGNMENT_BARE.finditer(line):
            name = match.group("qname") or match.group("name")
            rule_id = rules.match_name_rule(name)
            if rule_id:
                add(rule_id, name, match.group("bare"), *match.span("bare"))

    for match in rules.ENV_DEFAULT.finditer(line):
        rule_id = rules.match_name_rule(match.group("name"))
        if rule_id:
            group = _quoted_group(match)
            add(rule_id, match.group("name"), match.group(group), *match.span(group),
                note="hardcoded fallback value in an environment-variable lookup")

    for match in rules.BEARER_LITERAL.finditer(line):
        add("SS003", _find_variable_name(line, match.start()), match.group("value"),
            *match.span("value"), note="literal Bearer authorization value")
    return found


def _private_keys(line: str, line_no: int, next_line: str, is_comment: bool) -> list[_Candidate]:
    """SS004: private-key block headers, with a check for key material."""
    found = []
    for match in rules.PRIVATE_KEY_HEADER.finditer(line):
        rest = line[match.end():]
        has_body = bool(rules.KEY_BODY.match(rest) or rules.KEY_BODY.match(next_line))
        if has_body:
            severity, confidence = "HIGH", "HIGH"
            note = "key material follows the marker"
        else:
            severity, confidence = "LOW", "MEDIUM"
            note = "marker only; no key material found next to it"
        if is_comment:
            confidence = _DOWNGRADE[confidence]
            note += "; found in a commented-out line"
        found.append(_Candidate(
            rule_id="SS004", line_number=line_no, start=match.start(), end=match.end(),
            value="", variable_name=_find_variable_name(line, match.start()),
            severity=severity, confidence=confidence,
            masked=f"-----BEGIN {match.group('kind')}----- [key material redacted]", note=note,
        ))
    return found


def _connection_strings(line: str, line_no: int, is_comment: bool) -> list[_Candidate]:
    """SS005: connection URIs with an embedded user:password@host."""
    found = []
    for match in rules.CONNECTION_STRING.finditer(line):
        password = match.group("password")
        if rules.is_ignored_value(password):
            continue
        host = match.group("host").lower()
        local = host in rules.LOCAL_HOSTS
        confidence, note = _confidence(password, is_comment)
        if local:
            note = "; ".join(n for n in ("local development host (credentials are often reused elsewhere)", note) if n)
        found.append(_Candidate(
            rule_id="SS005", line_number=line_no, start=match.start("user"), end=match.end("password"),
            value=password, variable_name=_find_variable_name(line, match.start()),
            severity="MEDIUM" if local else "HIGH", confidence=confidence,
            masked=f"{match.group('scheme').lower()}://{MASK}:{MASK}@{MASK}", note=note,
        ))
    return found


def _deduplicate(candidates: list[_Candidate]) -> list[_Candidate]:
    """Keep one finding per credential occurrence.

    If several rules match overlapping text on the same line, the most
    specific rule wins (RULE_PRIORITY), then the longer match.
    """
    ordered = sorted(
        candidates,
        key=lambda c: (c.line_number, rules.RULE_PRIORITY[c.rule_id], -(c.end - c.start), c.start),
    )
    kept: list[_Candidate] = []
    for cand in ordered:
        overlaps = any(
            k.line_number == cand.line_number and cand.start < k.end and k.start < cand.end
            for k in kept
        )
        if not overlaps:
            kept.append(cand)
    return sorted(kept, key=lambda c: (c.line_number, c.start, c.rule_id))


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------

def _split_lines(source_code: str) -> list[str]:
    """Split on '\\n' only, so line numbers match what editors display."""
    return [line[:-1] if line.endswith("\r") else line for line in source_code.split("\n")]


def scan_text(source_code: str, filename: str = "pasted_code.py") -> ScanResult:
    """Scan source code given as a string.

    The filename is used only for display and to decide the file format.
    Raises ScanError for unsupported types, oversized or binary input.
    """
    display_name = safe_filename(filename)
    ext = validate_extension(display_name)
    if source_code is None:
        source_code = ""
    if not isinstance(source_code, str):
        raise ScanError("Source code must be provided as text.")
    validate_text_size(source_code)
    if "\x00" in source_code:
        raise ScanError("The input appears to be a binary file and was not scanned.")

    if not source_code.strip():
        return ScanResult(display_name, [], 0, ["The input is empty. Nothing was scanned."])

    lines = _split_lines(source_code)
    warnings: list[str] = []
    candidates: list[_Candidate] = []
    for index, raw_line in enumerate(lines):
        line = raw_line[:MAX_LINE_LENGTH]
        if len(raw_line) > MAX_LINE_LENGTH:
            warnings.append(
                f"Line {index + 1} is longer than {MAX_LINE_LENGTH:,} characters; only the first part was scanned."
            )
        next_line = lines[index + 1][:MAX_LINE_LENGTH] if index + 1 < len(lines) else ""
        comment = _is_comment(line)
        candidates += _name_based(line, index + 1, ext, comment)
        candidates += _private_keys(line, index + 1, next_line, comment)
        candidates += _connection_strings(line, index + 1, comment)

    findings = []
    for number, cand in enumerate(_deduplicate(candidates), start=1):
        rule = rules.RULES[cand.rule_id]
        findings.append(Finding(
            finding_id=f"F{number:03d}",
            rule_id=rule.rule_id,
            vulnerability_type=rule.vulnerability_type,
            filename=display_name,
            line_number=cand.line_number,
            column=cand.start + 1,
            severity=cand.severity,
            confidence=cand.confidence,
            masked_secret=cand.masked,
            description=rule.description,
            security_risk=rule.security_risk,
            remediation_hint=rule.remediation_hint,
            cwe_reference=rule.cwe_reference,
            variable_name=cand.variable_name,
            context_note=cand.note,
            span=(cand.start, cand.end),
        ))
    line_count = len(lines) - 1 if lines[-1] == "" else len(lines)  # ignore the empty piece after a final newline
    return ScanResult(display_name, findings, line_count, warnings)


def scan_file(file_path: str | Path) -> ScanResult:
    """Safely read a supported local file and scan it. The file is never modified."""
    path = Path(file_path)
    return scan_text(read_text_file(path), path.name)


def calculate_risk_score(findings: list[Finding]) -> int:
    """SecretShield heuristic risk indicator (0-100), not a CVSS score.

    score = min(100, 25 x HIGH + 10 x MEDIUM + 3 x LOW)
    0 means no supported rule matched - not that the code is secure.
    """
    total = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    return min(100, total)


def risk_level(score: int) -> str:
    if score == 0:
        return "None detected"
    if score < 25:
        return "Low"
    if score < 50:
        return "Moderate"
    if score < 75:
        return "High"
    return "Critical"


def generate_summary(findings: list[Finding]) -> dict:
    """Counts by severity, confidence and category, plus the risk score."""
    by_severity = {level: 0 for level in ("HIGH", "MEDIUM", "LOW")}
    by_confidence = {level: 0 for level in ("HIGH", "MEDIUM", "LOW")}
    by_type: dict[str, int] = {}
    for f in findings:
        by_severity[f.severity] += 1
        by_confidence[f.confidence] += 1
        by_type[f.vulnerability_type] = by_type.get(f.vulnerability_type, 0) + 1
    triggered = sorted({f.rule_id for f in findings})
    score = calculate_risk_score(findings)
    return {
        "total_findings": len(findings),
        "by_severity": by_severity,
        "by_confidence": by_confidence,
        "by_type": dict(sorted(by_type.items())),
        "rules_triggered": triggered,
        "rules_triggered_count": len(triggered),
        "supported_rules_count": len(rules.RULES),
        "risk_score": score,
        "risk_level": risk_level(score),
        "risk_score_formula": RISK_SCORE_FORMULA,
    }


def mask_source(source_code: str, findings: list[Finding]) -> str:
    """Return a copy of the code with every *detected* value replaced by the
    mask, and private-key bodies hidden. Undetected secrets are not masked."""
    lines = _split_lines(source_code)
    spans: dict[int, list[tuple[int, int]]] = {}
    key_lines: list[int] = []
    for f in findings:
        if f.rule_id == "SS004":
            if f.severity == "HIGH":  # HIGH means key material was found next to the marker
                key_lines.append(f.line_number)
        else:
            spans.setdefault(f.line_number, []).append(f.span)

    for line_no, line_spans in spans.items():
        line = lines[line_no - 1]
        for start, end in sorted(line_spans, reverse=True):
            line = line[:start] + MASK + line[end:]
        lines[line_no - 1] = line

    for line_no in key_lines:
        header = lines[line_no - 1]
        marker = header.find("PRIVATE KEY")
        escaped_newline = header.find("\\n", marker) if marker >= 0 else -1
        if escaped_newline >= 0:  # whole key on one line with literal \n escapes (JSON / .env)
            lines[line_no - 1] = header[:escaped_newline] + "\\n[private key material hidden]"
            continue
        index = line_no
        while index < len(lines) and index - line_no < 200:
            body = lines[index].strip()
            if "-----END" in body or (body and not _BASE64_LINE.fullmatch(body)):
                break
            if body:
                lines[index] = "[private key material hidden]"
            index += 1

    out = []
    for line in lines:
        out.append(line if len(line) <= MAX_LINE_LENGTH else line[:MAX_LINE_LENGTH] + " ...[line truncated]")
    return "\n".join(out)
