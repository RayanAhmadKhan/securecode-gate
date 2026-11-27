"""API security review (Rayan): route guards, export rate limit, and no data leaks across users.

1. Route inventory: every /api route is listed here with the roles the contract gives it. The
   test reads the real dependency tree, so a new route with no session check, no CSRF, or a
   different role set fails until someone reviews it and adds it to the table.
2. Report export is rate limited per user and the limit is audited (login and upload limits
   are covered in test_auth_api.py and test_scans_api.py).
3. Nothing one user can read contains another user's password hash, session token or CSRF token.
"""
from __future__ import annotations

import dataclasses
import io
import json
import sqlite3
import zipfile

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from backend.app.auth.dependencies import get_session
from backend.app.config import CSRF_HEADER_NAME, SESSION_COOKIE_NAME, load_settings
from backend.app.main import create_app
from tests.conftest import TEST_PASSWORD

EXPORT_LIMIT = 3
ALL = frozenset({"admin", "analyst", "viewer"})
WRITERS = frozenset({"admin", "analyst"})
ADMIN = frozenset({"admin"})
LOGGED_IN = "any session"  # no role check, but a session (and CSRF on writes) is required

# Contract (docs/contracts.md "API"): (method, path) -> who may call it.
EXPECTED_ROUTES = {
    ("POST", "/api/auth/login"): "public",
    ("POST", "/api/auth/logout"): LOGGED_IN,
    ("GET", "/api/auth/me"): LOGGED_IN,
    ("POST", "/api/scans"): WRITERS,
    ("GET", "/api/scans"): ALL,
    ("GET", "/api/scans/{scan_id}"): ALL,
    ("GET", "/api/scans/{scan_id}/findings"): ALL,
    ("GET", "/api/scans/{scan_id}/report"): WRITERS,
    ("POST", "/api/findings/{finding_id}/suppress"): WRITERS,
    ("POST", "/api/findings/{finding_id}/unsuppress"): ADMIN,
    ("GET", "/api/admin/rules"): ADMIN,
    ("PUT", "/api/admin/rules"): ADMIN,
    ("GET", "/api/admin/audit"): ADMIN,
    ("POST", "/api/admin/users"): ADMIN,
    ("GET", "/api/admin/users"): ADMIN,
    ("POST", "/api/admin/users/{user_id}/disable"): ADMIN,
    ("POST", "/api/admin/users/{user_id}/enable"): ADMIN,
    ("POST", "/api/admin/users/{user_id}/role"): ADMIN,
    ("POST", "/api/admin/users/{user_id}/password"): ADMIN,
}


# --- 1. route inventory ----------------------------------------------------------------------


def _calls(dependant) -> list:
    """Every dependency callable in the tree, depth first."""
    found = []
    for dep in dependant.dependencies:
        found.append(dep.call)
        found.extend(_calls(dep))
    return found


def _roles(calls: list) -> frozenset[str] | None:
    """The role set enforced by require_role(...), read from the dependency's closure."""
    role_sets = set()
    for call in calls:
        if getattr(call, "__qualname__", "").startswith("require_role."):
            cells = dict(zip(call.__code__.co_freevars, call.__closure__ or ()))
            role_sets.add(cells["allowed"].cell_contents)
    assert len(role_sets) <= 1, f"conflicting role checks: {role_sets}"
    return role_sets.pop() if role_sets else None


def _flatten(routes, prefix: str = "", extra: tuple = ()):
    """(full path, route, include-level dependency calls). Older FastAPI copies included routes
    into app.routes as APIRoute; newer versions wrap each included router instead."""
    for route in routes:
        if isinstance(route, APIRoute):
            yield prefix + route.path, route, extra
        elif hasattr(route, "original_router") and hasattr(route, "include_context"):
            ctx = route.include_context
            calls = tuple(d.dependency for d in ctx.dependencies)
            yield from _flatten(route.original_router.routes, prefix + ctx.prefix, extra + calls)


def _api_routes() -> dict[tuple[str, str], list]:
    app = create_app(load_settings({}))
    routes = {}
    for path, route, extra in _flatten(app.routes):
        if path.startswith("/api/"):
            for method in route.methods:
                routes[(method, path)] = [*extra, *_calls(route.dependant)]
    return routes


def test_every_api_route_is_reviewed() -> None:
    assert set(_api_routes()) == set(EXPECTED_ROUTES)


@pytest.mark.parametrize("key", sorted(EXPECTED_ROUTES), ids=lambda k: f"{k[0]} {k[1]}")
def test_route_has_the_contract_guard(key) -> None:
    calls = _api_routes()[key]
    expected = EXPECTED_ROUTES[key]
    if expected == "public":
        assert get_session not in calls and _roles(calls) is None
        return
    # get_session is what checks the cookie and, on POST/PUT/PATCH/DELETE, the CSRF header.
    assert get_session in calls, f"{key} does not require a session"
    if expected == LOGGED_IN:
        assert _roles(calls) is None
    else:
        assert _roles(calls) == expected


# --- shared setup: an app with a small export limit ------------------------------------------


@pytest.fixture
def settings(tmp_path):
    return dataclasses.replace(
        load_settings({}), db_path=tmp_path / "test.db", upload_tmp_dir=tmp_path / "uploads",
        export_rate_limit_per_minute=EXPORT_LIMIT,
    )


def _zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("app/run.py", "import os\n\ndef run(cmd):\n    os.system(cmd)\n")
    return buffer.getvalue()


@pytest.fixture
def scan_id(client, login_as) -> str:
    login_as("analyst")
    response = client.post("/api/scans", files={"file": ("p.zip", _zip(), "application/zip")})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _events(db: sqlite3.Connection, action: str) -> list[sqlite3.Row]:
    return db.execute("SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)).fetchall()


# --- 2. export rate limit --------------------------------------------------------------------


def test_report_export_is_rate_limited_per_user_and_audited(app, client, db, scan_id, create_user) -> None:
    for _ in range(EXPORT_LIMIT):
        assert client.get(f"/api/scans/{scan_id}/report").status_code == 200

    blocked = client.get(f"/api/scans/{scan_id}/report", params={"format": "sarif"})
    assert blocked.status_code == 429
    assert blocked.json() == {"error": {"code": "RATE_LIMITED", "message": "Too many report exports. Try again later."}}
    assert int(blocked.headers["Retry-After"]) >= 1

    hits = _events(db, "ratelimit.hit")
    assert len(hits) == 1
    assert hits[0]["outcome"] == "denied" and hits[0]["actor_role"] == "analyst"
    assert json.loads(hits[0]["details_json"]) == {"scope": "report_export"}
    assert len(_events(db, "report.export")) == EXPORT_LIMIT  # the blocked one exported nothing

    # The limit is per user: a second analyst can still export.
    create_user("analyst", "analyst2")
    with TestClient(app) as other:
        login = other.post("/api/auth/login", json={"username": "analyst2", "password": TEST_PASSWORD})
        other.headers[CSRF_HEADER_NAME] = login.json()["csrf_token"]
        assert other.get(f"/api/scans/{scan_id}/report").status_code == 200


def test_denied_viewer_does_not_use_up_the_export_limit(app, client, db, scan_id, create_user) -> None:
    create_user("viewer")
    with TestClient(app) as viewer:
        viewer.post("/api/auth/login", json={"username": "viewer", "password": TEST_PASSWORD})
        for _ in range(EXPORT_LIMIT + 2):
            assert viewer.get(f"/api/scans/{scan_id}/report").status_code == 403
    assert _events(db, "ratelimit.hit") == []


def test_export_limit_reads_its_env_variable() -> None:
    assert load_settings({}).export_rate_limit_per_minute == 30
    assert load_settings({"SCG_EXPORT_RATE_LIMIT_PER_MINUTE": "7"}).export_rate_limit_per_minute == 7
    with pytest.raises(ValueError):
        load_settings({"SCG_EXPORT_RATE_LIMIT_PER_MINUTE": "0"})


# --- 3. no data leaks across users -----------------------------------------------------------


def test_no_response_or_audit_entry_leaks_credentials(app, client, db, scan_id, create_user) -> None:
    analyst_token = client.cookies.get(SESSION_COOKIE_NAME)
    analyst_csrf = client.headers[CSRF_HEADER_NAME]
    finding_id = client.get(f"/api/scans/{scan_id}/findings").json()["items"][0]["id"]
    suppressed = client.post(f"/api/findings/{finding_id}/suppress",
                             json={"reason": "reviewed: test helper only", "confirm": True})
    assert suppressed.status_code == 200

    create_user("admin")
    create_user("viewer")
    hashes = [row["password_hash"] for row in db.execute("SELECT password_hash FROM users")]
    with TestClient(app) as admin, TestClient(app) as viewer:
        admin_login = admin.post("/api/auth/login", json={"username": "admin", "password": TEST_PASSWORD})
        admin.headers[CSRF_HEADER_NAME] = admin_login.json()["csrf_token"]
        created = admin.post("/api/admin/users",
                             json={"username": "newbie", "password": "A-Long-Enough-Pass-1", "role": "viewer", "confirm": True})
        assert created.status_code == 201
        assert set(created.json()) == {"id", "username", "role", "created_at"}
        viewer.post("/api/auth/login", json={"username": "viewer", "password": TEST_PASSWORD})

        bodies = [
            viewer.get("/api/auth/me").text,
            viewer.get("/api/scans").text,
            viewer.get(f"/api/scans/{scan_id}").text,
            viewer.get(f"/api/scans/{scan_id}/findings").text,
            admin.get(f"/api/scans/{scan_id}/report").text,
            admin.get(f"/api/scans/{scan_id}/report", params={"format": "sarif"}).text,
            admin.get("/api/admin/rules").text,
            admin.get("/api/admin/audit", params={"limit": 500}).text,
            created.text,
        ]
    secrets = [analyst_token, analyst_csrf, TEST_PASSWORD, "A-Long-Enough-Pass-1", *hashes]
    for body in bodies:
        assert "password_hash" not in body
        for secret in secrets:
            assert secret not in body
    # The viewer's own /me must not carry the analyst's CSRF token either.
    assert analyst_csrf not in bodies[0]
