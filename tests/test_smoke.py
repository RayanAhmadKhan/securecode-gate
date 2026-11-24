"""Smoke tests: the app boots, routes exist, errors and headers follow the contract."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.app.main import SECURITY_HEADERS, create_app

IMPLEMENTED_ROUTES = [
    ("post", "/api/scans"),
    ("get", "/api/scans"),
    ("get", "/api/scans/some-id"),
    ("get", "/api/scans/some-id/findings"),
    ("post", "/api/findings/some-id/suppress"),
    ("post", "/api/findings/some-id/unsuppress"),
    ("get", "/api/admin/rules"),
    ("put", "/api/admin/rules"),
    ("get", "/api/admin/audit"),
    ("post", "/api/admin/users"),
    ("get", "/api/scans/some-id/report"),
]

STUB_ROUTES: list[tuple[str, str]] = []  # every contract route is implemented


def test_app_starts_and_me_requires_auth(client: TestClient) -> None:
    response = client.get("/api/auth/me")
    assert response.status_code == 401
    assert response.json() == {
        "error": {"code": "AUTH_REQUIRED", "message": "Authentication required."}
    }


@pytest.mark.parametrize(("method", "path"), IMPLEMENTED_ROUTES + STUB_ROUTES)
def test_stub_routes_require_login(client: TestClient, method: str, path: str) -> None:
    response = client.request(method, path)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "AUTH_REQUIRED"


@pytest.mark.parametrize(("method", "path"), IMPLEMENTED_ROUTES + STUB_ROUTES)
def test_every_api_route_is_registered(client: TestClient, login_as, method: str, path: str) -> None:
    login_as("admin")  # admin passes every role check, so the endpoint itself answers
    response = client.request(method, path)
    assert response.status_code != 405, "route not registered for this method"
    if (method, path) in STUB_ROUTES:
        assert response.json()["error"]["code"] == "NOT_IMPLEMENTED"
    else:
        assert response.status_code != 501


@pytest.mark.parametrize("path", ["/api/auth/me", "/", "/api/does-not-exist"])
def test_security_headers_on_every_response(client: TestClient, path: str) -> None:
    response = client.get(path)
    for name, value in SECURITY_HEADERS.items():
        assert response.headers[name] == value


def test_api_responses_are_not_cached(client: TestClient) -> None:
    assert client.get("/api/auth/me").headers["Cache-Control"] == "no-store"


def test_unknown_api_route_returns_stable_not_found(client: TestClient) -> None:
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.json() == {"error": {"code": "NOT_FOUND", "message": "Not found."}}


def test_frontend_is_served(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "SecureCode Gate" in response.text


def test_unhandled_exception_returns_generic_error_without_details(settings) -> None:
    app = create_app(settings)

    async def boom() -> None:
        raise RuntimeError("password=hunter2 in C:\\secret\\path.py")

    app.add_api_route("/api/test-boom", boom)
    app.router.routes.insert(0, app.router.routes.pop())  # ahead of the static "/" mount

    with TestClient(app) as client:
        response = client.get("/api/test-boom")

    assert response.status_code == 500
    assert response.json() == {
        "error": {"code": "INTERNAL_ERROR", "message": "An internal error occurred."}
    }
    assert "hunter2" not in response.text
    assert "Traceback" not in response.text
    assert response.headers["X-Frame-Options"] == "DENY"
