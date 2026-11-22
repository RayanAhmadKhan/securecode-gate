"""Schema tests: all tables exist and the database enforces append-only/immutable rules."""
from __future__ import annotations

import sqlite3

import pytest

from backend.app.db.connection import init_db

EXPECTED_TABLES = {
    "users",
    "sessions",
    "scans",
    "findings",
    "suppressions",
    "rule_configs",
    "audit_events",
}


def _insert_audit_event(db: sqlite3.Connection) -> None:
    db.execute(
        "INSERT INTO audit_events (ts, action, outcome, details_json) VALUES (?, ?, ?, ?)",
        ("2026-11-22T10:00:00Z", "login.failure", "denied", "{}"),
    )
    db.commit()


def test_all_tables_created(db: sqlite3.Connection) -> None:
    rows = db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    assert EXPECTED_TABLES <= {row["name"] for row in rows}


def test_init_db_is_idempotent(settings, db: sqlite3.Connection) -> None:
    init_db(settings.db_path)  # second run on an existing DB must not fail


def test_audit_events_cannot_be_updated(db: sqlite3.Connection) -> None:
    _insert_audit_event(db)
    with pytest.raises(sqlite3.IntegrityError, match="audit log is append-only"):
        db.execute("UPDATE audit_events SET outcome = ?", ("success",))


def test_audit_events_cannot_be_deleted(db: sqlite3.Connection) -> None:
    _insert_audit_event(db)
    with pytest.raises(sqlite3.IntegrityError, match="audit log is append-only"):
        db.execute("DELETE FROM audit_events")


def test_rule_config_versions_are_immutable(db: sqlite3.Connection) -> None:
    db.execute(
        "INSERT INTO rule_configs (version, config_json, changed_at) VALUES (?, ?, ?)",
        (1, "{}", "2026-11-22T10:00:00Z"),
    )
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        db.execute("UPDATE rule_configs SET config_json = ?", ('{"x": 1}',))


def test_invalid_role_rejected(db: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
            ("u1", "mallory", "x", "superuser", "2026-11-22T10:00:00Z"),
        )


def test_foreign_keys_enforced(db: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            ("h", "no-such-user", "c", "2026-11-22T10:00:00Z", "2026-11-22T10:30:00Z"),
        )
