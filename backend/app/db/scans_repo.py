"""Scans table repository. Parameterized SQL only; filters are bound, the SQL text is fixed."""
from __future__ import annotations

import json
import sqlite3
from typing import Any

SCAN_STATUSES = ("queued", "completed", "rejected", "failed")
MAX_SKIPPED_STORED = 200
MAX_LIST_LIMIT = 500

# Complete literal statements: CLAUDE.md allows no SQL built at runtime (no f-strings or "+"),
# so the column list is repeated. tests/test_sql_literals.py keeps both lists equal to the table.
_GET = (
    "SELECT id, owner_id, original_filename, sha256, size_bytes, file_count, status, error_code, "
    "rule_config_version, engine_version, started_at, finished_at, duration_ms, files_ignored, skipped_json "
    "FROM scans WHERE id = ?"
)
_LIST = (
    "SELECT id, owner_id, original_filename, sha256, size_bytes, file_count, status, error_code, "
    "rule_config_version, engine_version, started_at, finished_at, duration_ms, files_ignored, skipped_json "
    "FROM scans "
    "WHERE (? IS NULL OR status = ?) "
    "AND (? IS NULL OR instr(lower(original_filename), lower(?)) > 0) "
    "ORDER BY started_at DESC, rowid DESC LIMIT ?"
)


def insert(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    owner_id: str,
    original_filename: str,
    sha256: str,
    size_bytes: int,
    status: str,
    engine_version: str,
    started_at: str,
    rule_config_version: int | None = None,
    error_code: str | None = None,
    finished_at: str | None = None,
    duration_ms: int | None = None,
) -> None:
    if status not in SCAN_STATUSES:
        raise ValueError(f"unknown scan status: {status}")
    conn.execute(
        "INSERT INTO scans (id, owner_id, original_filename, sha256, size_bytes, file_count, status, "
        "error_code, rule_config_version, engine_version, started_at, finished_at, duration_ms) "
        "VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)",
        (scan_id, owner_id, original_filename, sha256, size_bytes, status, error_code,
         rule_config_version, engine_version, started_at, finished_at, duration_ms),
    )
    conn.commit()


def finish(
    conn: sqlite3.Connection,
    scan_id: str,
    *,
    status: str,
    finished_at: str,
    duration_ms: int,
    error_code: str | None = None,
    file_count: int = 0,
    files_ignored: int = 0,
    skipped: list[dict[str, str]] | None = None,
) -> None:
    if status not in ("completed", "failed"):
        raise ValueError(f"a running scan can only finish as completed or failed, not {status}")
    skipped_json = json.dumps((skipped or [])[:MAX_SKIPPED_STORED])
    conn.execute(
        "UPDATE scans SET status = ?, error_code = ?, file_count = ?, files_ignored = ?, "
        "skipped_json = ?, finished_at = ?, duration_ms = ? WHERE id = ? AND status = 'queued'",
        (status, error_code, file_count, files_ignored, skipped_json, finished_at, duration_ms, scan_id),
    )
    conn.commit()


def get(conn: sqlite3.Connection, scan_id: str) -> dict[str, Any] | None:
    row = conn.execute(_GET, (scan_id,)).fetchone()
    return dict(row) if row is not None else None


def list_scans(
    conn: sqlite3.Connection, status: str | None = None, query: str | None = None, limit: int = 100
) -> list[dict[str, Any]]:
    """Newest first. `query` matches the file name case-insensitively (no LIKE wildcards)."""
    limit = max(1, min(int(limit), MAX_LIST_LIMIT))
    rows = conn.execute(_LIST, (status, status, query, query, limit)).fetchall()
    return [dict(row) for row in rows]


def severity_summary(conn: sqlite3.Connection, scan_id: str) -> dict[str, int]:
    """Open findings per severity, plus the number of suppressed findings."""
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "suppressed": 0}
    rows = conn.execute(
        "SELECT severity, status, COUNT(*) AS n FROM findings WHERE scan_id = ? GROUP BY severity, status",
        (scan_id,),
    ).fetchall()
    for row in rows:
        if row["status"] == "suppressed":
            summary["suppressed"] += row["n"]
        else:
            summary[row["severity"]] += row["n"]
    return summary


def fail_interrupted(conn: sqlite3.Connection, finished_at: str) -> list[str]:
    """Restart recovery: scans still 'queued' when the server starts can never finish (the
    process that ran them is gone). Mark them failed / INTERNAL_ERROR. Returns their ids.

    Assumes one server process (the documented deployment); several workers sharing a DB would
    need a per-process owner column instead.
    """
    with conn:
        ids = [r["id"] for r in conn.execute("SELECT id FROM scans WHERE status = 'queued'")]
        conn.execute(
            "UPDATE scans SET status = 'failed', error_code = 'INTERNAL_ERROR', finished_at = ? "
            "WHERE status = 'queued'",
            (finished_at,),
        )
    return ids
