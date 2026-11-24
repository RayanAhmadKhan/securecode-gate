"""Findings table repository. Parameterized SQL only. `column` is an SQL keyword: always quoted."""
from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterable
from typing import Any

from backend.app.engine.models import Finding

# Findings joined with their ACTIVE suppression (by fingerprint) and who created it.
# Complete literal statements: CLAUDE.md allows no SQL built at runtime (no f-strings or "+"),
# so the select list is repeated. tests/test_sql_literals.py keeps both lists identical and
# complete.
_GET = (
    'SELECT f.id, f.scan_id, f.rule_id, f.rule_name, f.rule_version, f.language, f.file_path, f.line, f."column", '
    "f.end_line, f.snippet, f.severity, f.confidence, f.message, f.recommendation, f.cwe, f.evidence_json, "
    "f.fingerprint, f.status, s.reason AS s_reason, s.created_at AS s_created_at, u.username AS s_created_by "
    "FROM findings f "
    "LEFT JOIN suppressions s ON s.fingerprint = f.fingerprint AND s.revoked_at IS NULL "
    "LEFT JOIN users u ON u.id = s.created_by "
    "WHERE f.id = ?"
)
_LIST_FOR_SCAN = (
    'SELECT f.id, f.scan_id, f.rule_id, f.rule_name, f.rule_version, f.language, f.file_path, f.line, f."column", '
    "f.end_line, f.snippet, f.severity, f.confidence, f.message, f.recommendation, f.cwe, f.evidence_json, "
    "f.fingerprint, f.status, s.reason AS s_reason, s.created_at AS s_created_at, u.username AS s_created_by "
    "FROM findings f "
    "LEFT JOIN suppressions s ON s.fingerprint = f.fingerprint AND s.revoked_at IS NULL "
    "LEFT JOIN users u ON u.id = s.created_by "
    "WHERE f.scan_id = ? "
    "AND (? IS NULL OR f.severity = ?) AND (? IS NULL OR f.confidence = ?) "
    "AND (? IS NULL OR f.rule_id = ?) AND (? IS NULL OR f.status = ?) "
    "ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, "
    'f.file_path, f.line, f."column"'
)


def insert_many(conn: sqlite3.Connection, scan_id: str, findings: Iterable[Finding]) -> int:
    """Insert all findings of a scan; returns how many were inserted.

    Does not commit: the caller owns the transaction, so the findings are stored together with
    the suppressions carried over to them, or not at all (see api/scans.py).
    """
    rows = [
        (
            str(uuid.uuid4()), scan_id, f.rule_id, f.rule_name, f.rule_version, f.language,
            f.file_path, f.line, f.column, f.end_line, f.snippet, f.severity, f.confidence,
            f.message, f.recommendation, f.cwe, json.dumps(f.evidence, sort_keys=True, default=str),
            f.fingerprint,
        )
        for f in findings
    ]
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
    """Most severe first, then by file and position. Suppressed findings carry who/why/when."""
    rows = conn.execute(
        _LIST_FOR_SCAN,
        (scan_id, severity, severity, confidence, confidence, rule_id, rule_id, status, status),
    ).fetchall()
    return [_to_finding(row) for row in rows]


def get(conn: sqlite3.Connection, finding_id: str) -> dict[str, Any] | None:
    row = conn.execute(_GET, (finding_id,)).fetchone()
    return _to_finding(row) if row is not None else None


def _to_finding(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    item["evidence"] = json.loads(item.pop("evidence_json"))
    reason, created_at, created_by = item.pop("s_reason"), item.pop("s_created_at"), item.pop("s_created_by")
    item["suppression"] = (
        {"reason": reason, "created_by": created_by, "created_at": created_at}
        if item["status"] == "suppressed" and reason is not None
        else None
    )
    return item
