"""Tests for scripts/seed_users.py."""
from __future__ import annotations

import pytest

from backend.app.auth.passwords import verify_password
from backend.app.db import users_repo
from scripts.seed_users import seed_users

ENV = {
    "SCG_SEED_ADMIN_PASSWORD": "admin-pass-1234",
    "SCG_SEED_ANALYST_PASSWORD": "analyst-pass-1234",
    "SCG_SEED_VIEWER_PASSWORD": "viewer-pass-1234",
}


def test_seed_creates_three_roles_with_env_passwords(settings, db) -> None:
    assert seed_users(settings, ENV) == {"admin": "created", "analyst": "created", "viewer": "created"}
    for name in ("admin", "analyst", "viewer"):
        user = users_repo.get_by_username(db, name)
        assert user.role == name
        assert verify_password(ENV[f"SCG_SEED_{name.upper()}_PASSWORD"], user.password_hash)
    events = db.execute("SELECT details_json FROM audit_events WHERE action = 'user.create'").fetchall()
    assert len(events) == 3
    assert not any("pass-1234" in e["details_json"] for e in events)


def test_seed_is_idempotent_and_never_resets_passwords(settings, db) -> None:
    seed_users(settings, ENV)
    changed = ENV | {"SCG_SEED_ADMIN_PASSWORD": "another-pass-9999"}
    assert seed_users(settings, changed)["admin"] == "exists"
    admin = users_repo.get_by_username(db, "admin")
    assert verify_password("admin-pass-1234", admin.password_hash)


@pytest.mark.parametrize(
    "env",
    [
        {k: v for k, v in ENV.items() if k != "SCG_SEED_VIEWER_PASSWORD"},
        ENV | {"SCG_SEED_ANALYST_PASSWORD": "short"},
    ],
)
def test_seed_refuses_missing_or_weak_passwords_without_writing(settings, db, env) -> None:
    with pytest.raises(ValueError):
        seed_users(settings, env)
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0


def test_seed_error_message_never_contains_password(settings) -> None:
    with pytest.raises(ValueError) as info:
        seed_users(settings, ENV | {"SCG_SEED_ANALYST_PASSWORD": "tiny"})
    assert "tiny" not in str(info.value)
