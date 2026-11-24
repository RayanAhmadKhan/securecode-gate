"""Shared helpers for the JSON and SARIF report builders.

Security decisions:
- Reports leave the server as files that get shared, attached to tickets and uploaded to other
  tools, so every snippet is passed through the engine's secret redaction AGAIN here. The engine
  already redacts before storing; this is defence in depth in case a stored snippet predates a
  redaction pattern.
- Only fields from an explicit allow-list are exported (no owner ids or internal columns by
  accident when the DB schema grows).
"""
from __future__ import annotations

from typing import Any

from backend.app.engine.snippets import redact_secrets

TOOL_NAME = "SecureCode Gate"
REPORT_VERSION = "1.0"

SCAN_FIELDS = (
    "id", "original_filename", "sha256", "size_bytes", "file_count", "files_ignored", "status",
    "error_code", "rule_config_version", "engine_version", "started_at", "finished_at", "duration_ms",
)
FINDING_FIELDS = (
    "id", "rule_id", "rule_name", "rule_version", "language", "file_path", "line", "column", "end_line",
    "snippet", "severity", "confidence", "message", "recommendation", "cwe", "evidence", "fingerprint",
    "status", "suppression",
)


def safe_snippet(snippet: str | None) -> str:
    return redact_secrets(snippet or "")


def export_scan(scan: dict[str, Any]) -> dict[str, Any]:
    return {key: scan.get(key) for key in SCAN_FIELDS}


def export_finding(finding: dict[str, Any]) -> dict[str, Any]:
    item = {key: finding.get(key) for key in FINDING_FIELDS}
    item["snippet"] = safe_snippet(item["snippet"])
    return item
