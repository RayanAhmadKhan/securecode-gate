"""HTTP tests for login/logout/me, lockout, rate limiting, session expiry, CSRF and RBAC."""
from __future__ import annotations

import dataclasses
import json
import sqlite3
from collections.abc import Callable, Iterator
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from backend.app.auth.sessions import hash_token
from backend.app.config import CSRF_HEADER_NAME, SESSION_COOKIE_NAME
from backend.app.db.timeutil import to_iso, utcnow
from backend.app.main import create_app
from tests.conftest import TEST_PASSWORD

LOGIN = "/api/auth/login"
WRONG = "wrong-password-123"


def audit_rows(db: sqlite3.Connection, action: str) -> list[dict]:
    rows = db.execute(
        "SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)
    ).fetchall()
    return [dict(r) | {"details": json.loads(r["details_json"])} for r in rows]


def all_audit_text(db: sqlite3.Connection) -> str:
    return " ".join(r["details_json"] for r in db.execute("SELECT details_json FROM audit_events"))


@pytest.fixture
def make_client(settings, client) -> Iterator[Callable[..., TestClient]]:
    """A client for an app with overridden settings, sharing the same temp DB."""
    opened: list[TestClient] = []

    def _make(**overrides) -> TestClient:
        c = TestClient(create_app(dataclasses.replace(settings, **overrides)))
        c.__enter__()
        opened.append(c)
        return c

    yield _make
    for c in opened:
        c.__exit__(None, None, None)


# --- login --------------------------------------------------------------------


def test_login_success(client, db, create_user) -> None:
    user = create_user("analyst")
    response = client.post(LOGIN, json={"username": "analyst", "password": TEST_PASSWORD})

    assert response.status_code == 200
    body = response.json()
    assert body["user"] == {"id": user.id, "username": "analyst", "role": "analyst"}
    assert len(body["csrf_token"]) >= 43
    assert "password_hash" not in response.text

    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"{SESSION_COOKIE_NAME}=")
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie
    assert "Path=/" in cookie
    assert "Secure" not in cookie  # testserver counts as local; real hosts get Secure

    token = client.cookies.get(SESSION_COOKIE_NAME)
    stored = [r["id"] for r in db.execute("SELECT id FROM sessions")]
    assert stored == [hash_token(token)]  # only the hash is stored

    [event] = audit_rows(db, "login.success")
    assert event["actor_id"] == user.id and event["outcome"] == "success"
    assert TEST_PASSWORD not in all_audit_text(db)
    assert token not in all_audit_text(db)


def test_secure_cookie_on_non_local_host(settings, create_user) -> None:
    create_user("analyst")
    with TestClient(create_app(settings), base_url="http://scg.example.edu") as c:
        response = c.post(LOGIN, json={"username": "analyst", "password": TEST_PASSWORD})
    assert response.status_code == 200
    assert "Secure" in response.headers["set-cookie"]


def test_wrong_password_and_unknown_user_look_identical(client, db, create_user) -> None:
    create_user("analyst")
    wrong_pw = client.post(LOGIN, json={"username": "analyst", "password": WRONG})
    no_user = client.post(LOGIN, json={"username": "ghost", "password": WRONG})

    assert wrong_pw.status_code == no_user.status_code == 401
    assert wrong_pw.json() == no_user.json() == {
        "error": {"code": "INVALID_CREDENTIALS", "message": "Invalid username or password."}
    }
    assert SESSION_COOKIE_NAME not in client.cookies

    reasons = [e["details"]["reason"] for e in audit_rows(db, "login.failure")]
    assert reasons == ["bad_password", "unknown_user"]
    assert WRONG not in all_audit_text(db)


def test_login_validation_does_not_echo_password(client) -> None:
    response = client.post(LOGIN, json={"username": "a", "password": "p" * 500})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert "ppppp" not in response.text

    extra = client.post(LOGIN, json={"username": "a", "password": "b", "role": "admin"})
    assert extra.status_code == 422


# --- lockout --------------------------------------------------------------------


def test_lockout_after_five_failures(make_client, db, create_user) -> None:
    user = create_user("viewer")
    c = make_client(login_rate_limit_per_minute=100)  # isolate lockout from rate limiting

    for _ in range(5):
        assert c.post(LOGIN, json={"username": "viewer", "password": WRONG}).status_code == 401
    assert audit_rows(db, "login.failure")[-1]["details"]["locked"] is True

    # Locked: even the right password is refused...
    right = c.post(LOGIN, json={"username": "viewer", "password": TEST_PASSWORD})
    assert right.status_code == 423
    assert right.json()["error"]["code"] == "ACCOUNT_LOCKED"
    # ...and a wrong guess learns nothing about the lock.
    wrong = c.post(LOGIN, json={"username": "viewer", "password": WRONG})
    assert wrong.status_code == 401
    assert wrong.json()["error"]["code"] == "INVALID_CREDENTIALS"

    # After the lock expires the correct password works and the counter resets.
    db.execute(
        "UPDATE users SET locked_until = ? WHERE id = ?",
        (to_iso(utcnow() - timedelta(seconds=1)), user.id),
    )
    db.commit()
    assert c.post(LOGIN, json={"username": "viewer", "password": TEST_PASSWORD}).status_code == 200
    row = db.execute("SELECT failed_logins, locked_until FROM users WHERE id = ?", (user.id,)).fetchone()
    assert tuple(row) == (0, None)


def test_successful_login_resets_failure_count(make_client, db, create_user) -> None:
    user = create_user("viewer")
    c = make_client(login_rate_limit_per_minute=100)
    for _ in range(4):
        c.post(LOGIN, json={"username": "viewer", "password": WRONG})
    assert c.post(LOGIN, json={"username": "viewer", "password": TEST_PASSWORD}).status_code == 200
    for _ in range(4):
        c.post(LOGIN, json={"username": "viewer", "password": WRONG})
    assert c.post(LOGIN, json={"username": "viewer", "password": TEST_PASSWORD}).status_code == 200
    assert db.execute("SELECT locked_until FROM users WHERE id = ?", (user.id,)).fetchone()[0] is None


# --- rate limiting -----------------------------------------------------------------


def test_login_rate_limited_per_ip_and_username(client, db, create_user) -> None:
    create_user("analyst")
    for _ in range(5):
        client.post(LOGIN, json={"username": "ghost", "password": WRONG})

    limited = client.post(LOGIN, json={"username": "GHOST", "password": WRONG})  # case-insensitive key
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "RATE_LIMITED"
    assert int(limited.headers["Retry-After"]) >= 1

    [event] = audit_rows(db, "ratelimit.hit")
    assert event["outcome"] == "denied" and event["details"]["scope"] == "login"

    # A different username from the same IP is a separate bucket.
    ok = client.post(LOGIN, json={"username": "analyst", "password": TEST_PASSWORD})
    assert ok.status_code == 200


# --- sessions --------------------------------------------------------------------------


def test_me_returns_user_and_csrf(client, login_as) -> None:
    csrf = login_as("analyst")
    body = client.get("/api/auth/me").json()
    assert body["user"]["role"] == "analyst"
    assert body["csrf_token"] == csrf


def test_idle_expired_session_rejected(client, db, login_as) -> None:
    login_as("analyst")
    db.execute("UPDATE sessions SET expires_at = ?", (to_iso(utcnow() - timedelta(seconds=1)),))
    db.commit()
    response = client.get("/api/auth/me")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "AUTH_REQUIRED"
    assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


def test_absolute_expired_session_rejected(client, db, login_as) -> None:
    login_as("analyst")
    db.execute("UPDATE sessions SET created_at = ?", (to_iso(utcnow() - timedelta(hours=8, seconds=1)),))
    db.commit()
    assert client.get("/api/auth/me").status_code == 401


def test_relogin_rotates_session(client, create_user) -> None:
    create_user("analyst")
    client.post(LOGIN, json={"username": "analyst", "password": TEST_PASSWORD})
    old_token = client.cookies.get(SESSION_COOKIE_NAME)
    client.post(LOGIN, json={"username": "analyst", "password": TEST_PASSWORD})
    assert client.cookies.get(SESSION_COOKIE_NAME) != old_token

    client.cookies.set(SESSION_COOKIE_NAME, old_token)
    assert client.get("/api/auth/me").status_code == 401


def test_forged_cookie_rejected(client) -> None:
    client.cookies.set(SESSION_COOKIE_NAME, "forged-token")
    assert client.get("/api/auth/me").status_code == 401


# --- CSRF + logout ---------------------------------------------------------------------


def test_logout_without_csrf_rejected(client, db, login_as) -> None:
    login_as("analyst")
    client.headers.pop(CSRF_HEADER_NAME)

    response = client.post("/api/auth/logout")
    assert response.status_code == 403
    assert response.json() == {
        "error": {"code": "CSRF_FAILED", "message": "Missing or invalid CSRF token."}
    }
    [event] = audit_rows(db, "access.denied")
    assert event["details"]["reason"] == "csrf"
    assert client.get("/api/auth/me").status_code == 200  # still logged in


def test_wrong_csrf_rejected(client, login_as) -> None:
    login_as("analyst")
    client.headers[CSRF_HEADER_NAME] = "not-the-token"
    assert client.post("/api/auth/logout").json()["error"]["code"] == "CSRF_FAILED"


def test_logout_with_csrf(client, db, login_as) -> None:
    login_as("analyst")
    response = client.post("/api/auth/logout")
    assert response.status_code == 204
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"{SESSION_COOKIE_NAME}=")
    assert "Max-Age=0" in cookie  # browser deletes the cookie immediately
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie
    assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    assert len(audit_rows(db, "logout")) == 1
    assert client.get("/api/auth/me").status_code == 401


def test_csrf_checked_on_protected_post_routes(client, login_as) -> None:
    login_as("analyst")
    client.headers.pop(CSRF_HEADER_NAME)
    assert client.post("/api/scans").json()["error"]["code"] == "CSRF_FAILED"


# --- role-based access ----------------------------------------------------------------------


def test_viewer_cannot_use_analyst_route(client, db, login_as) -> None:
    login_as("viewer")
    response = client.post("/api/scans")

    assert response.status_code == 403
    assert response.json() == {
        "error": {"code": "FORBIDDEN", "message": "You do not have permission to perform this action."}
    }
    [event] = audit_rows(db, "access.denied")
    assert event["actor_role"] == "viewer"
    assert event["outcome"] == "denied"
    assert event["target_id"] == "POST /api/scans"
    assert event["details"]["reason"] == "role"


def test_viewer_can_read_scans(client, login_as) -> None:
    login_as("viewer")
    response = client.get("/api/scans")
    assert response.status_code == 200
    assert response.json() == {"items": []}


@pytest.mark.parametrize(
    ("role", "method", "path", "allowed"),
    [
        ("analyst", "post", "/api/scans", True),
        ("analyst", "post", "/api/findings/x/suppress", True),
        ("analyst", "post", "/api/findings/x/unsuppress", False),
        ("analyst", "get", "/api/scans/x/report", True),
        ("analyst", "get", "/api/admin/audit", False),
        ("viewer", "get", "/api/scans/x/report", False),
        ("viewer", "post", "/api/findings/x/suppress", False),
        ("viewer", "put", "/api/admin/rules", False),
        ("admin", "post", "/api/findings/x/unsuppress", True),
        ("admin", "post", "/api/admin/users", True),
    ],
)
def test_role_matrix(client, login_as, role, method, path, allowed) -> None:
    login_as(role)
    status = client.request(method, path).status_code
    if allowed:
        # Past auth/CSRF/role: a built endpoint rejects the empty body (422) or the bogus id (404).
        assert status in (404, 422, 501)
    else:
        assert status == 403
