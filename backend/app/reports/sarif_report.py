"""SARIF 2.1.0 report (FR-6), as specified in CLAUDE.md / docs/contracts.md.

- `tool.driver`: name "SecureCode Gate", engine version, and `rules[]` for every registered rule
  (id, name, shortDescription, fullDescription, help, defaultConfiguration.level and
  properties.security-severity, so GitHub code scanning can rank them).
- `results[]`: ruleId/ruleIndex, level (critical/high -> error, medium -> warning, low -> note),
  message, physicalLocation (relative POSIX uri, region startLine / 1-based startColumn / endLine /
  redacted snippet), partialFingerprints, and `suppressions[]` (kind "external" + justification)
  only on suppressed findings.
- `run.properties`: rule_config_version and engine_version, so a report states exactly which
  rules produced it.

Pure function, no I/O. Column numbers are character (code point) offsets, hence `columnKind`.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import quote

from backend.app.engine.rules import all_rules
from backend.app.reports.common import TOOL_NAME, safe_snippet

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# GitHub code scanning reads properties.security-severity (0.0-10.0):
# >= 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, < 4.0 low.
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
PARTIAL_FINGERPRINT_KEY = "primaryLocationLineHash"


def sarif_level(severity: str) -> str:
    return LEVELS.get(severity, "warning")


def artifact_uri(file_path: str) -> str:
    """Relative URI for a POSIX path inside the upload (spaces and '%' etc. percent-encoded)."""
    return quote(file_path.replace("\\", "/").lstrip("/"), safe="/")


def _effective_severities(findings: list[dict[str, Any]]) -> dict[str, str]:
    """Severity each rule had in THIS scan (the rule config may override the default)."""
    return {f["rule_id"]: f["severity"] for f in findings}


def _rules(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    effective = _effective_severities(findings)
    descriptors = []
    for rule in all_rules():
        severity = effective.get(rule.id, rule.default_severity)
        descriptors.append({
            "id": rule.id,
            "name": rule.name,
            "shortDescription": {"text": rule.name},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.recommendation},
            "defaultConfiguration": {"level": sarif_level(severity)},
            "properties": {
                "security-severity": SECURITY_SEVERITY.get(severity, "5.5"),
                "severity": severity,
                "cwe": rule.cwe,
                "language": rule.language,
                "rule_version": rule.version,
                "tags": ["security", rule.cwe],
            },
        })
    return descriptors


def _suppressions(finding: dict[str, Any]) -> list[dict[str, Any]]:
    suppression = finding.get("suppression") or {}
    entry: dict[str, Any] = {
        "kind": "external",
        "status": "accepted",
        "justification": suppression.get("reason") or "Suppressed (no reason recorded).",
    }
    if suppression:
        entry["properties"] = {
            "suppressed_by": suppression.get("created_by"),
            "suppressed_at": suppression.get("created_at"),
        }
    return [entry]


def _result(finding: dict[str, Any], rule_index: dict[str, int]) -> dict[str, Any]:
    start_line = max(int(finding["line"]), 1)
    region = {
        "startLine": start_line,
        "startColumn": int(finding["column"]) + 1,  # SARIF columns are 1-based
        "endLine": max(int(finding.get("end_line") or start_line), start_line),
        "snippet": {"text": safe_snippet(finding.get("snippet"))},
    }
    result: dict[str, Any] = {
        "ruleId": finding["rule_id"],
        "level": sarif_level(finding["severity"]),
        "message": {"text": finding["message"]},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": artifact_uri(finding["file_path"])},
                "region": region,
            }
        }],
        "partialFingerprints": {PARTIAL_FINGERPRINT_KEY: finding["fingerprint"]},
        "properties": {
            "severity": finding["severity"],
            "confidence": finding["confidence"],
            "cwe": finding["cwe"],
            "evidence": finding.get("evidence") or {},
            "status": finding.get("status", "open"),
        },
    }
    if finding["rule_id"] in rule_index:
        result["ruleIndex"] = rule_index[finding["rule_id"]]
    if finding.get("status") == "suppressed":
        result["suppressions"] = _suppressions(finding)
    return result


def build_sarif_report(scan: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    """A SARIF 2.1.0 log with one run for one completed scan."""
    rules = _rules(findings)
    rule_index = {rule["id"]: i for i, rule in enumerate(rules)}
    engine_version = scan.get("engine_version")
    invocation: dict[str, Any] = {"executionSuccessful": scan.get("status") == "completed"}
    if scan.get("started_at"):
        invocation["startTimeUtc"] = scan["started_at"]
    if scan.get("finished_at"):
        invocation["endTimeUtc"] = scan["finished_at"]
    return {
        "version": SARIF_VERSION,
        "$schema": SARIF_SCHEMA,
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": engine_version,
                    "semanticVersion": engine_version,
                    "rules": rules,
                }
            },
            "automationDetails": {"id": f"securecode-gate/{scan['id']}"},
            "invocations": [invocation],
            "columnKind": "unicodeCodePoints",
            "properties": {
                "rule_config_version": scan.get("rule_config_version"),
                "engine_version": engine_version,
                "scan_id": scan["id"],
                "upload_sha256": scan.get("sha256"),
            },
            "results": [_result(f, rule_index) for f in findings],
        }],
    }
