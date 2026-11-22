"""FastAPI dependencies for authentication, CSRF and role checks.

Usage in a router:
    @router.post("", dependencies=[Depends(require_role("analyst", "admin"))])
or, to get the session:
    def handler(session: Session = Depends(require_role("admin"))): ...

Security decisions:
- Authorization is decided here on the server; the UI hiding a button is never enough.
- CSRF is checked inside `get_session` for every POST/PUT/PATCH/DELETE, so any route that
  requires login is CSRF-protected automatically — a developer cannot forget it.
- Order of checks: no session → 401 AUTH_REQUIRED; bad CSRF → 403 CSRF_FAILED;
  wrong role → 403 FORBIDDEN. Denials are audited as `access.denied`.
- The 403 never says whether the requested record exists.
"""
from __future__ import annotations

import sqlite3
from collections.abc import Callable

from fastapi import Depends, Request

from backend.app.auth.sessions import Session, csrf_matches, resolve_session
from backend.app.config import CSRF_HEADER_NAME, SESSION_COOKIE_NAME
from backend.app.db import audit_repo
from backend.app.db.connection import get_db
from backend.app.db.users_repo import ROLES
from backend.app.errors import ApiError, ErrorCode

STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _deny(conn: sqlite3.Connection, request: Request, session: Session, reason: str) -> None:
    audit_repo.log_event(
        conn,
        session.user,
        "access.denied",
        ("route", f"{request.method} {request.url.path}"),
        "denied",
        client_ip(request),
        {"reason": reason, "method": request.method, "path": request.url.path},
    )


def get_session(request: Request, conn: sqlite3.Connection = Depends(get_db)) -> Session:
    """Require a valid session (and a valid CSRF header on state-changing requests)."""
    session = resolve_session(
        conn, request.cookies.get(SESSION_COOKIE_NAME), request.app.state.settings
    )
    if session is None:
        raise ApiError(401, ErrorCode.AUTH_REQUIRED, "Authentication required.")

    if request.method in STATE_CHANGING_METHODS and not csrf_matches(
        session, request.headers.get(CSRF_HEADER_NAME)
    ):
        _deny(conn, request, session, "csrf")
        raise ApiError(403, ErrorCode.CSRF_FAILED, "Missing or invalid CSRF token.")

    request.state.session = session
    return session


def require_role(*roles: str) -> Callable[..., Session]:
    """Dependency factory: allow only the given roles. Unknown role names fail at import time."""
    unknown = set(roles) - set(ROLES)
    if not roles or unknown:
        raise ValueError(f"require_role needs known roles, got {roles}")
    allowed = frozenset(roles)

    def dependency(
        request: Request,
        session: Session = Depends(get_session),
        conn: sqlite3.Connection = Depends(get_db),
    ) -> Session:
        if session.user.role not in allowed:
            _deny(conn, request, session, "role")
            raise ApiError(403, ErrorCode.FORBIDDEN, "You do not have permission to perform this action.")
        return session

    return dependency


ANY_ROLE = ROLES
