"""Repository tests: users, sessions, audit log (append-only + redaction)."""
from __future__ import annotations

import inspect
import json
import sqlite3
from datetime import timedelta

import pytest

from backend.app.db import audit_repo, sessions_repo, users_repo
from backend.app.db.timeutil import from_iso, to_iso, utcnow


def test_create_and_fetch_user(db: sqlite3.Connection) -> None:
    user = users_repo.create_user(db, "alice", "hash", "analyst")
    assert users_repo.get_by_username(db, "alice") == user
    assert users_repo.get_by_id(db, user.id) == user
    assert user.public() == {"id": user.id, "username": "alice", "role": "analyst"}
    assert users_repo.get_by_username(db, "nobody") is None


def test_unknown_role_rejected(db: sqlite3.Connection) -> None:
    with pytest.raises(ValueError):
        users_repo.create_user(db, "mallory", "hash", "root")


def test_sql_injection_in_username_is_just_data(db: sqlite3.Connection) -> None:
    users_repo.create_user(db, "alice", "hash", "viewer")
    assert users_repo.get_by_username(db, "' OR '1'='1") is None


def test_failed_logins_lock_at_threshold(db: sqlite3.Connection) -> None:
    user = users_repo.create_user(db, "bob", "hash", "viewer")
    lock_until = utcnow() + timedelta(minutes=15)
    results = [users_repo.record_failed_login(db, user.id, 3, lock_until) for _ in range(3)]
    assert results == [False, False, True]
    locked = users_repo.get_by_id(db, user.id)
    assert locked.is_locked(utcnow())
    assert locked.failed_logins == 0  # fresh tries after the lock expires
    users_repo.reset_failed_logins(db, user.id)
    assert not users_repo.get_by_id(db, user.id).is_locked(utcnow())


def test_sessions_roundtrip_and_expiry_cleanup(db: sqlite3.Connection) -> None:
    user = users_repo.create_user(db, "carol", "hash", "admin")
    now = utcnow()
    sessions_repo.insert(db, "h1", user.id, "csrf", to_iso(now), to_iso(now - timedelta(seconds=1)))
    sessions_repo.insert(db, "h2", user.id, "csrf", to_iso(now), to_iso(now + timedelta(minutes=30)))
    sessions_repo.delete_expired(db, to_iso(now))
    assert sessions_repo.get(db, "h1") is None
    assert sessions_repo.get(db, "h2") is not None
    sessions_repo.delete(db, "h2")
    assert sessions_repo.get(db, "h2") is None


def test_audit_redacts_sensitive_keys_at_any_depth(db: sqlite3.Connection) -> None:
    audit_repo.insert_event(
        db,
        action="login.failure",
        outcome="denied",
        details={
            "username": "alice",
            "password": "hunter2",
            "nested": {"api_token": "abc", "Session_ID": "xyz", "ok": 1},
            "items": [{"client_secret": "s"}],
        },
    )
    row = db.execute("SELECT details_json FROM audit_events").fetchone()
    raw = row["details_json"]
    for secret in ("hunter2", "abc", "xyz"):
        assert secret not in raw
    details = json.loads(raw)
    assert details["username"] == "alice"
    assert details["password"] == "[REDACTED]"
    assert details["nested"] == {"Session_ID": "[REDACTED]", "api_token": "[REDACTED]", "ok": 1}
    assert details["items"] == [{"client_secret": "[REDACTED]"}]


def test_audit_rejects_unknown_action_and_outcome(db: sqlite3.Connection) -> None:
    with pytest.raises(ValueError):
        audit_repo.insert_event(db, action="login.sucess", outcome="success")
    with pytest.raises(ValueError):
        audit_repo.insert_event(db, action="logout", outcome="ok")


def test_log_event_and_list_filters(db: sqlite3.Connection) -> None:
    user = users_repo.create_user(db, "dave", "hash", "analyst")
    audit_repo.log_event(db, user, "logout", ("session", None), "success", "127.0.0.1")
    audit_repo.log_event(db, None, "login.failure", None, "denied", "10.0.0.1", {"username": "x"})
    events = audit_repo.list_events(db)
    assert [e["action"] for e in events] == ["login.failure", "logout"]  # newest first
    only_dave = audit_repo.list_events(db, actor_id=user.id)
    assert len(only_dave) == 1
    assert only_dave[0]["actor_role"] == "analyst"
    assert only_dave[0]["target_type"] == "session"
    assert audit_repo.list_events(db, action="login.failure")[0]["details"] == {"username": "x"}
    assert from_iso(events[0]["ts"]) <= utcnow()


def test_audit_repo_exposes_no_update_or_delete() -> None:
    public = [name for name, _ in inspect.getmembers(audit_repo, inspect.isfunction)]
    assert not [n for n in public if n.startswith(("update", "delete", "remove", "edit"))]


def test_audit_rows_cannot_be_changed_through_sql(db: sqlite3.Connection) -> None:
    audit_repo.insert_event(db, action="logout", outcome="success")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("UPDATE audit_events SET action = 'login.success'")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("DELETE FROM audit_events")
