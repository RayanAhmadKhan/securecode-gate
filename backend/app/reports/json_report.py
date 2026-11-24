"""JSON report (FR-6). Shape documented in docs/contracts.md (GET /api/scans/{id}/report).

Pure function: takes the scan, its findings (with suppression who/why/when) and the summary as
plain dicts, so it is tested without a database or HTTP.
"""
from __future__ import annotations

from typing import Any

from backend.app.reports.common import REPORT_VERSION, TOOL_NAME, export_finding, export_scan


def build_json_report(
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    summary: dict[str, int],
    *,
    generated_at: str,
    skipped_files: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """The full JSON report for one completed scan."""
    exported = export_scan(scan)
    exported["skipped_files"] = list(skipped_files or [])
    return {
        "report_version": REPORT_VERSION,
        "generated_at": generated_at,
        "tool": {"name": TOOL_NAME, "engine_version": scan.get("engine_version")},
        "scan": exported,
        "rule_config_version": scan.get("rule_config_version"),
        "summary": dict(summary),
        "findings": [export_finding(f) for f in findings],
    }
