"""Account management by admins: list, create, disable/enable, role change, password reset.

Every change needs `"confirm": true`, is audited as `user.*` without the password, and takes effect
at once: disabling or a password reset ends the account's sessions; a role change applies to the
next request. An admin can't disable or demote themselves, and the last enabled admin can't be
removed.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from backend.app.config import CSRF_HEADER_NAME
from backend.app.db import users_repo
from backend.app.db.timeutil import utcnow
from tests.conftest import TEST_PASSWORD

NEW_PASSWORD = "A-Brand-New-Passphrase-7"


def _audit(db: sqlite3.Connection, action: str) -> list[dict]:
    rows = db.execute("SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)).fetchall()
    return [dict(r) | {"details": json.loads(r["details_json"] or "{}")} for r in rows]


def _sign_in(app, username: str, password: str = TEST_PASSWORD) -> tuple[TestClient, int]:
    client = TestClient(app)
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    if response.status_code == 200:
        client.headers[CSRF_HEADER_NAME] = response.json()["csrf_token"]
    return client, response.status_code


def _sign_in_body(app, username: str, password: str = TEST_PASSWORD) -> tuple[int, dict]:
    response = TestClient(app).post("/api/auth/login", json={"username": username, "password": password})
    return response.status_code, response.json()


@pytest.fixture
def admin(client, login_as):
    login_as("admin")
    return client


@pytest.fixture
def maria(create_user):
    return create_user("analyst", "maria")


# --- list and create ------------------------------------------------------------------------------


def test_list_users_shows_status_and_no_secrets(admin, maria) -> None:
    body = admin.get("/api/admin/users").json()
    assert [(u["username"], u["role"], u["status"]) for u in body["items"]] == [
        ("admin", "admin", "active"), ("maria", "analyst", "active")]
    assert set(body["items"][0]) == {"id", "username", "role", "created_at", "status"}
    assert "password" not in json.dumps(body) and "$2b$" not in json.dumps(body)


@pytest.mark.parametrize("confirm", [None, False, "yes"])
def test_creating_a_user_needs_confirmation(admin, db, confirm) -> None:
    body = {"username": "newbie", "password": NEW_PASSWORD, "role": "admin"}
    if confirm is not None:
        body["confirm"] = confirm
    response = admin.post("/api/admin/users", json=body)
    assert response.status_code == 422 and "confirm" in response.json()["error"]["message"]
    assert users_repo.get_by_username(db, "newbie") is None
    assert _audit(db, "user.create") == []


# --- disable / enable -----------------------------------------------------------------------------


def test_disable_signs_the_user_out_and_blocks_sign_in(app, admin, db, maria) -> None:
    maria_client, status = _sign_in(app, "maria")
    assert status == 200 and maria_client.get("/api/auth/me").status_code == 200

    response = admin.post(f"/api/admin/users/{maria.id}/disable", json={"confirm": True})
    assert response.status_code == 200 and response.json()["status"] == "disabled"

    assert maria_client.get("/api/auth/me").status_code == 401  # the open session ended at once
    assert _sign_in(app, "maria")[1] == 423  # right password: locked
    assert _sign_in(app, "maria", "wrong-password-123")[1] == 401  # wrong password: no hint
    assert users_repo.get_by_id(db, maria.id).is_disabled  # and failed tries don't lift it
    _, body = _sign_in_body(app, "maria")
    assert body["error"] == {"code": "ACCOUNT_LOCKED",
                             "message": "This account is locked. Try again later, or ask an administrator."}
    assert "temporarily" not in json.dumps(body)  # a disabled account doesn't unlock by waiting

    [event] = _audit(db, "user.disable")
    assert event["actor_role"] == "admin" and event["target_id"] == maria.id
    assert event["details"] == {"username": "maria", "role": "analyst", "signed_out": 1}


def test_enable_restores_sign_in(app, admin, db, maria) -> None:
    admin.post(f"/api/admin/users/{maria.id}/disable", json={"confirm": True})
    response = admin.post(f"/api/admin/users/{maria.id}/enable", json={"confirm": True})
    assert response.status_code == 200 and response.json()["status"] == "active"
    assert _sign_in(app, "maria")[1] == 200
    assert _audit(db, "user.enable")[-1]["details"] == {"username": "maria", "was": "disabled"}


def _lock_out(db: sqlite3.Connection, user_id: str) -> None:
    """The state 5 wrong passwords leave (tested in test_auth_api.py). Set directly here, because
    5 real attempts plus the sign-in afterwards would trip the 5-per-minute login rate limit."""
    users_repo.record_failed_login(db, user_id, 1, utcnow() + timedelta(minutes=15))


def test_enable_lifts_a_lockout_after_wrong_passwords(app, admin, db, maria) -> None:
    _lock_out(db, maria.id)
    assert _sign_in(app, "maria")[1] == 423
    assert admin.get("/api/admin/users").json()["items"][1]["status"] == "locked"
    assert admin.post(f"/api/admin/users/{maria.id}/enable", json={"confirm": True}).status_code == 200
    assert _audit(db, "user.enable")[-1]["details"]["was"] == "locked"
    assert _sign_in(app, "maria")[1] == 200


@pytest.mark.parametrize(("action", "message"), [("disable", "already disabled"), ("enable", "already active")])
def test_no_op_changes_are_refused(admin, maria, action, message) -> None:
    if action == "disable":
        admin.post(f"/api/admin/users/{maria.id}/disable", json={"confirm": True})
    response = admin.post(f"/api/admin/users/{maria.id}/{action}", json={"confirm": True})
    assert response.status_code == 422 and message in response.json()["error"]["message"]


# --- role change ----------------------------------------------------------------------------------


def test_role_change_applies_to_the_next_request(app, admin, db, maria) -> None:
    maria_client, _ = _sign_in(app, "maria")
    response = admin.post(f"/api/admin/users/{maria.id}/role", json={"role": "viewer", "confirm": True})
    assert response.status_code == 200 and response.json()["role"] == "viewer"
    assert maria_client.get("/api/auth/me").json()["user"]["role"] == "viewer"  # same session
    upload = maria_client.post("/api/scans", files={"file": ("p.zip", b"PK\x03\x04", "application/zip")})
    assert upload.status_code == 403
    assert _audit(db, "user.role_change")[-1]["details"] == {"username": "maria", "from": "analyst", "to": "viewer"}


@pytest.mark.parametrize(("role", "status"), [("analyst", 422), ("root", 422)])
def test_invalid_role_changes(admin, maria, role, status) -> None:
    response = admin.post(f"/api/admin/users/{maria.id}/role", json={"role": role, "confirm": True})
    assert response.status_code == status


# --- password reset -------------------------------------------------------------------------------


def test_password_reset_ends_sessions_and_swaps_the_password(app, admin, db, maria) -> None:
    maria_client, _ = _sign_in(app, "maria")
    response = admin.post(f"/api/admin/users/{maria.id}/password", json={"password": NEW_PASSWORD, "confirm": True})
    assert response.status_code == 200
    assert maria_client.get("/api/auth/me").status_code == 401
    assert _sign_in(app, "maria")[1] == 401
    assert _sign_in(app, "maria", NEW_PASSWORD)[1] == 200
    [event] = _audit(db, "user.password_reset")
    assert event["details"] == {"username": "maria", "signed_out": 1}
    everything = json.dumps(admin.get("/api/admin/audit", params={"limit": 500}).json()) + response.text
    assert NEW_PASSWORD not in everything


def test_weak_password_is_refused_without_changes(app, admin, db, maria) -> None:
    before = users_repo.get_by_id(db, maria.id).password_hash
    response = admin.post(f"/api/admin/users/{maria.id}/password", json={"password": "short", "confirm": True})
    assert response.status_code == 422 and "at least 12" in response.json()["error"]["message"]
    assert "short" not in response.text.replace("at least 12", "")
    assert users_repo.get_by_id(db, maria.id).password_hash == before
    assert _audit(db, "user.password_reset") == []


def test_password_reset_keeps_a_disabled_account_disabled(app, admin, db, maria) -> None:
    admin.post(f"/api/admin/users/{maria.id}/disable", json={"confirm": True})
    admin.post(f"/api/admin/users/{maria.id}/password", json={"password": NEW_PASSWORD, "confirm": True})
    assert users_repo.get_by_id(db, maria.id).is_disabled
    assert _sign_in(app, "maria", NEW_PASSWORD)[1] == 423


def test_password_reset_clears_a_temporary_lockout(app, admin, db, maria) -> None:
    _lock_out(db, maria.id)
    admin.post(f"/api/admin/users/{maria.id}/password", json={"password": NEW_PASSWORD, "confirm": True})
    assert _sign_in(app, "maria", NEW_PASSWORD)[1] == 200


def test_an_admin_can_reset_their_own_password_and_is_signed_out(app, admin, db) -> None:
    me = users_repo.get_by_username(db, "admin")
    response = admin.post(f"/api/admin/users/{me.id}/password", json={"password": NEW_PASSWORD, "confirm": True})
    assert response.status_code == 200
    assert admin.get("/api/auth/me").status_code == 401
    assert _sign_in(app, "admin", NEW_PASSWORD)[1] == 200


# --- guards ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(("path", "body"), [("disable", {}), ("role", {"role": "viewer"})])
def test_admins_cannot_disable_or_demote_themselves(admin, db, path, body) -> None:
    me = users_repo.get_by_username(db, "admin")
    response = admin.post(f"/api/admin/users/{me.id}/{path}", json={**body, "confirm": True})
    assert response.status_code == 422 and "your own account" in response.json()["error"]["message"]
    assert users_repo.get_by_id(db, me.id).role == "admin" and not users_repo.get_by_id(db, me.id).is_disabled


@pytest.mark.parametrize(("path", "body"), [("disable", {}), ("role", {"role": "analyst"})])
def test_the_last_enabled_admin_cannot_be_removed(admin, db, create_user, path, body) -> None:
    # Simulate a race: another admin disabled the acting admin a moment ago, directly in the
    # database, so its open session still works but it no longer counts as an enabled admin.
    # admin2 is now the last enabled admin and must not be disabled or demoted.
    other = create_user("admin", "admin2")
    users_repo.set_disabled(db, users_repo.get_by_username(db, "admin").id, True)
    assert users_repo.count_enabled_admins(db) == 1
    response = admin.post(f"/api/admin/users/{other.id}/{path}", json={**body, "confirm": True})
    assert response.status_code == 422 and "At least one enabled admin" in response.json()["error"]["message"]
    assert users_repo.get_by_id(db, other.id).role == "admin" and not users_repo.get_by_id(db, other.id).is_disabled


def test_with_two_admins_one_can_be_demoted(admin, db, create_user) -> None:
    other = create_user("admin", "admin2")
    response = admin.post(f"/api/admin/users/{other.id}/role", json={"role": "analyst", "confirm": True})
    assert response.status_code == 200 and users_repo.count_enabled_admins(db) == 1


@pytest.mark.parametrize("path", ["disable", "enable", "role", "password"])
def test_unknown_user_is_a_generic_404(admin, path) -> None:
    body = {"confirm": True, "role": "viewer"} if path == "role" else {"confirm": True}
    if path == "password":
        body["password"] = NEW_PASSWORD
    response = admin.post(f"/api/admin/users/00000000-0000-4000-8000-000000000000/{path}", json=body)
    assert response.status_code == 404 and response.json()["error"]["code"] == "NOT_FOUND"


@pytest.mark.parametrize(("path", "body"), [
    ("disable", {}), ("enable", {}), ("role", {"role": "viewer"}), ("password", {"password": NEW_PASSWORD}),
])
def test_every_change_needs_confirmation_and_csrf(admin, db, maria, path, body) -> None:
    unconfirmed = admin.post(f"/api/admin/users/{maria.id}/{path}", json=body)
    assert unconfirmed.status_code == 422 and "confirm" in unconfirmed.json()["error"]["message"]
    csrf = admin.headers.pop(CSRF_HEADER_NAME)
    no_csrf = admin.post(f"/api/admin/users/{maria.id}/{path}", json={**body, "confirm": True})
    admin.headers[CSRF_HEADER_NAME] = csrf
    assert no_csrf.status_code == 403 and no_csrf.json()["error"]["code"] == "CSRF_FAILED"
    assert users_repo.get_by_id(db, maria.id).role == "analyst"


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_non_admins_are_refused_and_audited(app, db, create_user, maria, role) -> None:
    create_user(role, f"{role}2")
    client, _ = _sign_in(app, f"{role}2")
    assert client.get("/api/admin/users").status_code == 403
    assert client.post(f"/api/admin/users/{maria.id}/disable", json={"confirm": True}).status_code == 403
    assert not users_repo.get_by_id(db, maria.id).is_disabled
    denied = [e for e in _audit(db, "access.denied") if e["actor_role"] == role]
    assert len(denied) == 2
