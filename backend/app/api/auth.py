"""Auth endpoints: login, logout, me.

Security decisions:
- Wrong username and wrong password return the identical 401 INVALID_CREDENTIALS, and an
  unknown username still costs one bcrypt check, so attackers cannot enumerate accounts.
- Login is rate limited per IP+username (case-insensitive key) before any password check.
- Lockout: `lockout_threshold` wrong passwords lock the account for `lockout_minutes`.
  While locked, ACCOUNT_LOCKED is only revealed to someone who supplies the correct
  password; wrong guesses still get INVALID_CREDENTIALS, so the lock itself does not
  confirm the account exists.
- Every login creates a brand-new session (and drops any previous one from this browser).
- Audit events never contain the password, token, or CSRF value.
"""
from __future__ import annotations

import sqlite3
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from backend.app.auth.dependencies import client_ip, get_session
from backend.app.auth.passwords import verify_password_or_dummy
from backend.app.auth.rate_limit import get_limiter
from backend.app.auth.sessions import Session, create_session, destroy_session
from backend.app.config import SESSION_COOKIE_NAME, Settings
from backend.app.db import audit_repo, users_repo
from backend.app.db.connection import get_db
from backend.app.db.timeutil import utcnow
from backend.app.errors import ApiError, ErrorCode

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


def _session_body(user: users_repo.User, csrf_token: str) -> dict[str, Any]:
    return {"user": user.public(), "csrf_token": csrf_token}


def _invalid_credentials() -> ApiError:
    return ApiError(401, ErrorCode.INVALID_CREDENTIALS, "Invalid username or password.")


def _cookie_kwargs(request: Request, settings: Settings) -> dict[str, Any]:
    return {
        "httponly": True,
        "samesite": "strict",
        "secure": settings.cookie_secure_for_host(request.headers.get("host")),
        "path": "/",
    }


@router.post("/login")
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    settings: Settings = request.app.state.settings
    ip = client_ip(request)

    limiter = get_limiter(request, "login", settings.login_rate_limit_per_minute)
    allowed, retry_after = limiter.hit(f"{ip}|{body.username.lower()}")
    if not allowed:
        audit_repo.log_event(
            conn, None, "ratelimit.hit", ("route", "POST /api/auth/login"), "denied", ip,
            {"scope": "login", "username": body.username},
        )
        raise ApiError(
            429, ErrorCode.RATE_LIMITED, "Too many login attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    now = utcnow()
    user = users_repo.get_by_username(conn, body.username)
    password_ok = verify_password_or_dummy(body.password, user.password_hash if user else None)

    def fail(reason: str, extra: dict[str, Any] | None = None) -> None:
        audit_repo.log_event(
            conn, None, "login.failure", ("user", user.id if user else None), "denied", ip,
            {"username": body.username, "reason": reason, **(extra or {})},
        )

    if user is None:
        fail("unknown_user")
        raise _invalid_credentials()

    if user.is_locked(now):
        fail("account_locked")
        if password_ok:
            # True for a lockout after wrong passwords and for an admin-disabled account alike,
            # without saying which (still only shown to someone with the correct password).
            raise ApiError(423, ErrorCode.ACCOUNT_LOCKED, "This account is locked. Try again later, or ask an administrator.")
        raise _invalid_credentials()

    if not password_ok:
        locked_now = users_repo.record_failed_login(
            conn, user.id, settings.lockout_threshold, now + timedelta(minutes=settings.lockout_minutes)
        )
        fail("bad_password", {"locked": locked_now})
        raise _invalid_credentials()

    users_repo.reset_failed_logins(conn, user.id)
    destroy_session(conn, request.cookies.get(SESSION_COOKIE_NAME))  # no session fixation
    token, csrf_token = create_session(conn, user, settings, now=now)
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        max_age=settings.session_absolute_hours * 3600,
        **_cookie_kwargs(request, settings),
    )
    audit_repo.log_event(conn, user, "login.success", ("user", user.id), "success", ip)
    return _session_body(user, csrf_token)


@router.post("/logout", status_code=204)
def logout(
    request: Request,
    session: Session = Depends(get_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    destroy_session(conn, request.cookies.get(SESSION_COOKIE_NAME))
    audit_repo.log_event(
        conn, session.user, "logout", ("user", session.user.id), "success", client_ip(request)
    )
    response = Response(status_code=204)
    response.delete_cookie(SESSION_COOKIE_NAME, **_cookie_kwargs(request, request.app.state.settings))
    return response


@router.get("/me")
def me(session: Session = Depends(get_session)) -> dict[str, Any]:
    return _session_body(session.user, session.csrf_token)
