"""Audit log repository: INSERT and SELECT only.

The audit log is append-only. This module deliberately has no update or delete function,
and the database triggers in schema.sql reject UPDATE/DELETE even if someone writes raw SQL.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any, Protocol

from backend.app.db.timeutil import to_iso, utcnow

AUDIT_ACTIONS = frozenset(
    {
        "login.success",
        "login.failure",
        "logout",
        "scan.submit",
        "scan.rejected",
        "scan.completed",
        "scan.failed",
        "finding.suppress",
        "finding.unsuppress",
        "report.export",
        "config.change",
        "user.create",
        "user.disable",
        "user.enable",
        "user.role_change",
        "user.password_reset",
        "access.denied",
        "ratelimit.hit",
    }
)
OUTCOMES = frozenset({"success", "denied", "error"})

# Any details key containing one of these words is replaced, at any nesting depth.
SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "token",
    "secret",
    "session",
    "cookie",
    "csrf",
    "authorization",
    "api_key",
    "apikey",
)
REDACTED = "[REDACTED]"
MAX_DETAIL_STRING = 500
MAX_LIMIT = 500


class Actor(Protocol):
    id: str
    role: str


def redact(value: Any) -> Any:
    """Return a copy of `value` with sensitive keys masked and long strings truncated."""
    if isinstance(value, dict):
        return {
            str(k): REDACTED if _is_sensitive(str(k)) else redact(v) for k, v in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        return [redact(v) for v in value]
    if isinstance(value, str) and len(value) > MAX_DETAIL_STRING:
        return value[:MAX_DETAIL_STRING] + "...[truncated]"
    return value


def _is_sensitive(key: str) -> bool:
    lowered = key.lower()
    return any(part in lowered for part in SENSITIVE_KEY_PARTS)


def insert_event(
    conn: sqlite3.Connection,
    *,
    action: str,
    outcome: str,
    actor_id: str | None = None,
    actor_role: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> int:
    if action not in AUDIT_ACTIONS:
        raise ValueError(f"unknown audit action: {action}")
    if outcome not in OUTCOMES:
        raise ValueError(f"unknown audit outcome: {outcome}")
    details_json = json.dumps(redact(details or {}), sort_keys=True, default=str)
    cursor = conn.execute(
        "INSERT INTO audit_events "
        "(ts, actor_id, actor_role, action, target_type, target_id, outcome, ip, details_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (to_iso(utcnow()), actor_id, actor_role, action, target_type, target_id, outcome, ip, details_json),
    )
    conn.commit()  # committed immediately so the event survives even if the request then fails
    return int(cursor.lastrowid)


def log_event(
    conn: sqlite3.Connection,
    actor: Actor | None,
    action: str,
    target: tuple[str, str | None] | None,
    outcome: str,
    ip: str | None,
    details: dict[str, Any] | None = None,
) -> int:
    """Convenience wrapper: `actor` is a User (or None for anonymous), `target` is (type, id)."""
    target_type, target_id = target if target else (None, None)
    return insert_event(
        conn,
        action=action,
        outcome=outcome,
        actor_id=actor.id if actor else None,
        actor_role=actor.role if actor else None,
        target_type=target_type,
        target_id=target_id,
        ip=ip,
        details=details,
    )


def list_events(
    conn: sqlite3.Connection,
    action: str | None = None,
    actor_id: str | None = None,
    limit: int = 100,
    *,
    actor: str | None = None,
    outcome: str | None = None,
    before_id: int | None = None,
) -> list[dict[str, Any]]:
    """Newest first. Filters are bound as parameters; the SQL text itself is fixed.

    `actor` matches a user id or a username. `before_id` pages backwards (ids are increasing).
    """
    limit = max(1, min(int(limit), MAX_LIMIT))
    rows = conn.execute(
        "SELECT a.id, a.ts, a.actor_id, u.username AS actor_username, a.actor_role, a.action, "
        "a.target_type, a.target_id, a.outcome, a.ip, a.details_json "
        "FROM audit_events a LEFT JOIN users u ON u.id = a.actor_id "
        "WHERE (? IS NULL OR a.action = ?) AND (? IS NULL OR a.actor_id = ?) "
        "AND (? IS NULL OR a.actor_id = ? OR u.username = ?) "
        "AND (? IS NULL OR a.outcome = ?) AND (? IS NULL OR a.id < ?) "
        "ORDER BY a.id DESC LIMIT ?",
        (action, action, actor_id, actor_id, actor, actor, actor, outcome, outcome, before_id, before_id, limit),
    ).fetchall()
    events = []
    for row in rows:
        event = dict(row)
        event["details"] = json.loads(event.pop("details_json"))
        events.append(event)
    return events
