"""Suppressions repository (FR-5). Parameterized SQL only.

A suppression is keyed by the finding's FINGERPRINT (rule + file + normalized snippet), so the
decision follows the code: every finding with that fingerprint, in existing and future scans,
is shown as suppressed until an admin revokes it.

Rows are never deleted and only the revoke columns may change (enforced by triggers in
schema.sql). There is no delete function here on purpose.
"""
from __future__ import annotations

import sqlite3
import uuid
from typing import Any

from backend.app.db.timeutil import to_iso, utcnow


class AlreadySuppressed(Exception):
    pass


def active_for_fingerprint(conn: sqlite3.Connection, fingerprint: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT s.id, s.finding_id, s.fingerprint, s.reason, s.created_by, s.created_at, "
        "u.username AS created_by_username "
        "FROM suppressions s LEFT JOIN users u ON u.id = s.created_by "
        "WHERE s.fingerprint = ? AND s.revoked_at IS NULL",
        (fingerprint,),
    ).fetchone()
    return dict(row) if row is not None else None


def suppress(conn: sqlite3.Connection, *, finding_id: str, fingerprint: str, reason: str, user_id: str) -> int:
    """Create the active suppression and mark every finding with this fingerprint suppressed.

    Returns how many findings changed status. Raises AlreadySuppressed if one is already active.
    """
    try:
        with conn:  # one transaction: the suppression row and the status change go together
            conn.execute(
                "INSERT INTO suppressions (id, finding_id, fingerprint, reason, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), finding_id, fingerprint, reason, user_id, to_iso(utcnow())),
            )
            cursor = conn.execute(
                "UPDATE findings SET status = 'suppressed' WHERE fingerprint = ? AND status = 'open'",
                (fingerprint,),
            )
            return cursor.rowcount
    except sqlite3.IntegrityError as exc:
        if "idx_suppressions_one_active" in str(exc) or "UNIQUE" in str(exc):
            raise AlreadySuppressed() from None
        raise


def revoke(conn: sqlite3.Connection, *, fingerprint: str, user_id: str) -> int:
    """Revoke the active suppression (kept as history) and reopen findings with this fingerprint.

    Returns how many findings changed status, or -1 if there was no active suppression.
    """
    with conn:
        cursor = conn.execute(
            "UPDATE suppressions SET revoked_by = ?, revoked_at = ? WHERE fingerprint = ? AND revoked_at IS NULL",
            (user_id, to_iso(utcnow()), fingerprint),
        )
        if cursor.rowcount == 0:
            return -1
        reopened = conn.execute(
            "UPDATE findings SET status = 'open' WHERE fingerprint = ? AND status = 'suppressed'",
            (fingerprint,),
        )
        return reopened.rowcount


def apply_to_scan(conn: sqlite3.Connection, scan_id: str) -> int:
    """Mark new findings of a scan suppressed when an active suppression covers their fingerprint.

    Does not commit: it runs in the same transaction as findings_repo.insert_many (api/scans.py).
    """
    cursor = conn.execute(
        "UPDATE findings SET status = 'suppressed' WHERE scan_id = ? AND status = 'open' "
        "AND fingerprint IN (SELECT fingerprint FROM suppressions WHERE revoked_at IS NULL)",
        (scan_id,),
    )
    return cursor.rowcount


def history(conn: sqlite3.Connection, fingerprint: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT s.reason, s.created_at, s.revoked_at, cu.username AS created_by, ru.username AS revoked_by "
        "FROM suppressions s LEFT JOIN users cu ON cu.id = s.created_by "
        "LEFT JOIN users ru ON ru.id = s.revoked_by WHERE s.fingerprint = ? ORDER BY s.created_at, s.rowid",
        (fingerprint,),
    ).fetchall()
    return [dict(r) for r in rows]
