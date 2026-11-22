"""Server-side sessions.

Security decisions:
- The cookie holds a random 32-byte token; the DB stores only sha256(token), so a leaked
  database cannot be replayed as cookies.
- Two expiries: idle (sliding, refreshed on each request) and absolute (from login, never extended).
- A new token is issued on every login (prevents session fixation).
- Each session has its own random CSRF token, compared in constant time.
"""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta

from backend.app.config import Settings
from backend.app.db import sessions_repo, users_repo
from backend.app.db.timeutil import from_iso, to_iso, utcnow
from backend.app.db.users_repo import User

MAX_TOKEN_LENGTH = 128  # token_urlsafe(32) is 43 chars; anything far longer is garbage


@dataclass(frozen=True)
class Session:
    id: str  # sha256 of the token
    user: User
    csrf_token: str
    created_at: datetime
    expires_at: datetime


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _expiry(now: datetime, created_at: datetime, settings: Settings) -> datetime:
    idle = now + timedelta(minutes=settings.session_idle_minutes)
    absolute = created_at + timedelta(hours=settings.session_absolute_hours)
    return min(idle, absolute)


def create_session(
    conn: sqlite3.Connection, user: User, settings: Settings, now: datetime | None = None
) -> tuple[str, str]:
    """Create a session; returns (raw_token for the cookie, csrf_token for the client)."""
    now = now or utcnow()
    sessions_repo.delete_expired(conn, to_iso(now))
    token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    sessions_repo.insert(
        conn, hash_token(token), user.id, csrf_token, to_iso(now), to_iso(_expiry(now, now, settings))
    )
    return token, csrf_token


def resolve_session(
    conn: sqlite3.Connection, token: str | None, settings: Settings, now: datetime | None = None
) -> Session | None:
    """Return the live session for `token` (sliding its idle expiry), or None."""
    if not token or len(token) > MAX_TOKEN_LENGTH:
        return None
    now = now or utcnow()
    row = sessions_repo.get(conn, hash_token(token))
    if row is None:
        return None

    created_at = from_iso(row.created_at)
    absolute_end = created_at + timedelta(hours=settings.session_absolute_hours)
    if now >= from_iso(row.expires_at) or now >= absolute_end:
        sessions_repo.delete(conn, row.id)
        return None

    user = users_repo.get_by_id(conn, row.user_id)
    if user is None:
        sessions_repo.delete(conn, row.id)
        return None

    new_expiry = _expiry(now, created_at, settings)
    sessions_repo.update_expiry(conn, row.id, to_iso(new_expiry))
    return Session(row.id, user, row.csrf_token, created_at, new_expiry)


def destroy_session(conn: sqlite3.Connection, token: str | None) -> None:
    if token and len(token) <= MAX_TOKEN_LENGTH:
        sessions_repo.delete(conn, hash_token(token))


def csrf_matches(session: Session, header_value: str | None) -> bool:
    if not header_value:
        return False
    return secrets.compare_digest(session.csrf_token.encode(), header_value.encode())
