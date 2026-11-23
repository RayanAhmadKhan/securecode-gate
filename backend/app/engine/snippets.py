"""Snippet extraction with secret redaction, and stable fingerprints.

Security decisions:
- Snippets are the ONLY source code we keep after a scan, so secrets are redacted before
  the snippet leaves the engine (stored in the DB, shown in the UI, exported in reports).
- Redaction runs on the full lines BEFORE truncation, so a secret cut at the 200-char
  boundary cannot leak partially.
- Fingerprints hash the rule, the file and the whitespace-normalized redacted snippet (not
  the line number), so a finding keeps its fingerprint when code above it moves.
"""
from __future__ import annotations

import hashlib
import re

MAX_SNIPPET_CHARS = 200
MAX_SNIPPET_LINES = 5
REDACTED = "[REDACTED]"

_SECRET_NAME = (
    r"[\w-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|credential|authorization)[\w-]*"
)

_REDACTIONS: list[tuple[re.Pattern[str], str]] = [
    # PEM private keys (may span lines)
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
        "[REDACTED PRIVATE KEY]",
    ),
    # Well-known token formats
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED),  # AWS access key id
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), REDACTED),  # GitHub tokens
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"), REDACTED),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), REDACTED),  # Slack
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"), REDACTED),  # JWT
    # user:password@ inside URLs / connection strings
    (re.compile(r"(://[^/\s:@'\"`]+:)[^@\s'\"`]+@"), r"\1" + REDACTED + "@"),
    # secret-looking name assigned/passed a quoted literal: password = "x", "api_key": 'x', token=`x`
    (
        re.compile(rf"(?i)(\b{_SECRET_NAME}['\"]?\s*[:=]\s*)(['\"`])(?:(?!\2).)+\2"),
        r"\1\2" + REDACTED + r"\2",
    ),
    # same with a type annotation: secret_token: str = "x"
    (
        re.compile(rf"(?i)(\b{_SECRET_NAME}\s*:\s*[\w.\[\], |]+?\s*=\s*)(['\"`])(?:(?!\2).)+\2"),
        r"\1\2" + REDACTED + r"\2",
    ),
    # long opaque literals (keys, hashes, base64 blobs)
    (re.compile(r"(['\"`])[A-Za-z0-9+/_\-]{32,}={0,2}\1"), r"\1" + REDACTED + r"\1"),
]


def redact_secrets(text: str) -> str:
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def extract_snippet(lines: list[str], line: int, end_line: int, secrets: tuple[str, ...] = ()) -> str:
    """Offending line(s), indentation stripped, secrets redacted, at most 200 characters.

    `secrets` are exact values a rule knows are sensitive (e.g. GEN001's literal); they are
    blanked first, then the general redaction patterns run.
    """
    start = max(line, 1)
    end = min(max(end_line, start), start + MAX_SNIPPET_LINES - 1, len(lines))
    text = "\n".join(lines[i - 1].strip() for i in range(start, end + 1))
    for secret in secrets:
        if secret:
            text = text.replace(secret, REDACTED)
    text = redact_secrets(text)
    if len(text) > MAX_SNIPPET_CHARS:
        text = text[: MAX_SNIPPET_CHARS - 3] + "..."
    return text


def normalize_snippet(snippet: str) -> str:
    return " ".join(snippet.split())


def fingerprint(rule_id: str, file_path: str, snippet: str, occurrence: int = 1) -> str:
    """sha256 of rule id + file path + normalized snippet.

    `occurrence` distinguishes identical snippets in the same file (2nd, 3rd ... copy), so
    suppressing one copy does not silently suppress the others.
    """
    parts = [rule_id, file_path, normalize_snippet(snippet)]
    if occurrence > 1:
        parts.append(str(occurrence))
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def char_column(line_text: str, byte_column: int) -> int:
    """Convert a UTF-8 byte offset (ast/tree-sitter) to a 0-based character column."""
    return len(line_text.encode("utf-8")[:byte_column].decode("utf-8", errors="ignore"))
