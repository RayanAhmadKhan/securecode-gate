"""Findings table repository. Parameterized SQL only. `column` is an SQL keyword: always quoted."""
from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterable
from typing import Any

from backend.app.engine.models import Finding

_COLUMNS = (
    'id, scan_id, rule_id, rule_name, rule_version, language, file_path, line, "column", end_line, '
    "snippet, severity, confidence, message, recommendation, cwe, evidence_json, fingerprint, status"
)


def insert_many(conn: sqlite3.Connection, scan_id: str, findings: Iterable[Finding]) -> int:
    """Store all findings of a scan in one transaction; returns how many were stored."""
    rows = [
        (
            str(uuid.uuid4()), scan_id, f.rule_id, f.rule_name, f.rule_version, f.language,
            f.file_path, f.line, f.column, f.end_line, f.snippet, f.severity, f.confidence,
            f.message, f.recommendation, f.cwe, json.dumps(f.evidence, sort_keys=True, default=str),
            f.fingerprint,
        )
        for f in findings
    ]
    with conn:  # commits on success, rolls back on error
        conn.executemany(
            'INSERT INTO findings (id, scan_id, rule_id, rule_name, rule_version, language, file_path, line, "column", '
            "end_line, snippet, severity, confidence, message, recommendation, cwe, evidence_json, fingerprint, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')",
            rows,
        )
    return len(rows)


def list_for_scan(
    conn: sqlite3.Connection,
    scan_id: str,
    *,
    severity: str | None = None,
    confidence: str | None = None,
    rule_id: str | None = None,
    status: str | None = None,
) -> list[dict[str, Any]]:
    """Most severe first, then by file and position."""
    rows = conn.execute(
        f"SELECT {_COLUMNS} FROM findings WHERE scan_id = ? "
        "AND (? IS NULL OR severity = ?) AND (? IS NULL OR confidence = ?) "
        "AND (? IS NULL OR rule_id = ?) AND (? IS NULL OR status = ?) "
        "ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, "
        'file_path, line, "column"',
        (scan_id, severity, severity, confidence, confidence, rule_id, rule_id, status, status),
    ).fetchall()
    findings = []
    for row in rows:
        item = dict(row)
        item["evidence"] = json.loads(item.pop("evidence_json"))
        item["suppression"] = None  # filled in by the suppression workflow (FR-5)
        findings.append(item)
    return findings
