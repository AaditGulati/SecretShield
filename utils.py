"""Shared helpers for SecretShield: input validation, safe file reading,
masking and Shannon entropy.

Nothing in this module executes, imports or evaluates scanned content.
Scanned files are only ever treated as plain text.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

# ---------------------------------------------------------------------------
# Limits and supported formats
# ---------------------------------------------------------------------------

MAX_INPUT_BYTES = 1_048_576          # 1 MB hard limit for any single input
MAX_LINE_LENGTH = 4_000              # longer lines are truncated before regex matching
MAX_FILENAME_LENGTH = 100

SUPPORTED_EXTENSIONS = (".py", ".js", ".json", ".env", ".txt", ".yaml", ".yml")

# Fixed-length mask: the same output for every secret, so the mask does not
# reveal the length or any character of the original value.
MASK = "********"


class ScanError(Exception):
    """Raised for invalid input. Messages never contain scanned content."""


# ---------------------------------------------------------------------------
# Filename handling
# ---------------------------------------------------------------------------

_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._\- ]")


def safe_filename(name: str | None, default: str = "pasted_code.py") -> str:
    """Return a display-safe base filename.

    Directory components are dropped (no absolute paths in reports), control
    and markup characters are replaced, and the length is limited.
    """
    if not name:
        return default
    base = str(name).replace("\\", "/").split("/")[-1].strip()
    base = _UNSAFE_FILENAME_CHARS.sub("_", base)
    base = base.lstrip(" ")
    if not base or base in {".", ".."}:
        return default
    if len(base) > MAX_FILENAME_LENGTH:
        suffix = file_extension(base)
        base = base[: MAX_FILENAME_LENGTH - len(suffix)] + suffix
    return base


def file_extension(name: str) -> str:
    """Return the lowercase extension, treating a bare '.env' as '.env'."""
    base = str(name).replace("\\", "/").split("/")[-1].lower()
    if base == ".env":
        return ".env"
    return Path(base).suffix


def validate_extension(name: str) -> str:
    """Return the extension if supported, otherwise raise ScanError."""
    ext = file_extension(name)
    if ext not in SUPPORTED_EXTENSIONS:
        shown = ext if ext else "(none)"
        raise ScanError(
            f"Unsupported file type '{shown}'. Supported types: "
            + ", ".join(SUPPORTED_EXTENSIONS)
        )
    return ext


# ---------------------------------------------------------------------------
# Safe decoding and reading
# ---------------------------------------------------------------------------

def check_size(size: int) -> None:
    """Raise ScanError if an input of `size` bytes exceeds the 1 MB limit."""
    if size > MAX_INPUT_BYTES:
        raise ScanError(
            f"Input is too large ({size:,} bytes). "
            f"The maximum supported size is {MAX_INPUT_BYTES:,} bytes (1 MB)."
        )


def decode_bytes(data: bytes) -> str:
    """Decode raw bytes as UTF-8 text, rejecting oversized or binary data."""
    check_size(len(data))
    if b"\x00" in data[:8192]:
        raise ScanError("The input appears to be a binary file and was not scanned.")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ScanError("The input is not valid UTF-8 text and was not scanned.") from None


def read_text_file(path: str | Path) -> str:
    """Safely read a supported local text file.

    The size is checked with stat() before reading, and at most
    MAX_INPUT_BYTES + 1 bytes are read in case the file grows meanwhile.
    """
    file_path = Path(path)
    validate_extension(file_path.name)
    if not file_path.exists():
        raise ScanError(f"File not found: {safe_filename(file_path.name)}")
    if not file_path.is_file():
        raise ScanError(f"Not a regular file: {safe_filename(file_path.name)}")
    try:
        check_size(file_path.stat().st_size)
        with file_path.open("rb") as handle:
            data = handle.read(MAX_INPUT_BYTES + 1)
    except OSError:
        raise ScanError(f"The file could not be read: {safe_filename(file_path.name)}") from None
    return decode_bytes(data)


def validate_text_size(text: str) -> None:
    """Raise ScanError if pasted text exceeds the 1 MB limit."""
    check_size(len(text.encode("utf-8", errors="replace")))


# ---------------------------------------------------------------------------
# Masking and entropy
# ---------------------------------------------------------------------------

def mask_secret(_value: str | None = None) -> str:
    """Return the fixed mask. The argument is accepted only for readability
    at call sites; no part of it is ever used in the output."""
    return MASK


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character: H(X) = -sum(p(x) * log2 p(x)).

    Used only as one supporting signal for confidence, never on its own.
    """
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def env_var_name(variable_name: str) -> str:
    """Convert an identifier such as 'self.apiKey' or 'db-password' to
    an environment-variable style name such as 'API_KEY' or 'DB_PASSWORD'."""
    last = variable_name.split(".")[-1] if variable_name else ""
    snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", last)
    snake = re.sub(r"[^A-Za-z0-9]+", "_", snake).strip("_").upper()
    return snake or "SECRET_VALUE"
