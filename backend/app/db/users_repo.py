"""Users table repository. Parameterized SQL only."""
from __future__ import annotations

import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime

from backend.app.db.timeutil import from_iso, to_iso, utcnow

ROLES = ("admin", "analyst", "viewer")


@dataclass(frozen=True)
class User:
    id: str
    username: str
    password_hash: str
    role: str
    failed_logins: int
    locked_until: str | None
    created_at: str

    def is_locked(self, now: datetime) -> bool:
        return self.locked_until is not None and from_iso(self.locked_until) > now

    def public(self) -> dict[str, str]:
        """The only user fields ever sent to clients (never the password hash)."""
        return {"id": self.id, "username": self.username, "role": self.role}


# Complete literal statements: CLAUDE.md allows no SQL built at runtime (no f-strings or "+"),
# so the column list is repeated. tests/test_sql_literals.py keeps both lists equal to the table.
_GET_BY_ID = (
    "SELECT id, username, password_hash, role, failed_logins, locked_until, created_at "
    "FROM users WHERE id = ?"
)
_GET_BY_USERNAME = (
    "SELECT id, username, password_hash, role, failed_logins, locked_until, created_at "
    "FROM users WHERE username = ?"
)


def _to_user(row: sqlite3.Row | None) -> User | None:
    return User(**dict(row)) if row is not None else None


def create_user(conn: sqlite3.Connection, username: str, password_hash: str, role: str) -> User:
    if role not in ROLES:
        raise ValueError(f"unknown role: {role}")
    user_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO users (id, username, password_hash, role, failed_logins, locked_until, created_at) "
        "VALUES (?, ?, ?, ?, 0, NULL, ?)",
        (user_id, username, password_hash, role, to_iso(utcnow())),
    )
    conn.commit()
    user = get_by_id(conn, user_id)
    assert user is not None
    return user


def get_by_id(conn: sqlite3.Connection, user_id: str) -> User | None:
    row = conn.execute(_GET_BY_ID, (user_id,)).fetchone()
    return _to_user(row)


def get_by_username(conn: sqlite3.Connection, username: str) -> User | None:
    row = conn.execute(_GET_BY_USERNAME, (username,)).fetchone()
    return _to_user(row)


def username_taken(conn: sqlite3.Connection, username: str) -> bool:
    """Case-insensitive: `Admin` and `admin` must not exist as two look-alike accounts."""
    row = conn.execute("SELECT 1 FROM users WHERE lower(username) = lower(?)", (username,)).fetchone()
    return row is not None


def record_failed_login(
    conn: sqlite3.Connection, user_id: str, threshold: int, lock_until: datetime
) -> bool:
    """Count one failed login; lock the account when the count reaches `threshold`.

    Done in a single UPDATE so concurrent attempts cannot race past the threshold.
    When the lock is set, the counter resets so the user gets a fresh set of tries after it ends.
    Returns True if this attempt locked the account.
    """
    conn.execute(
        "UPDATE users SET "
        "  locked_until = CASE WHEN failed_logins + 1 >= ? THEN ? ELSE locked_until END, "
        "  failed_logins = CASE WHEN failed_logins + 1 >= ? THEN 0 ELSE failed_logins + 1 END "
        "WHERE id = ?",
        (threshold, to_iso(lock_until), threshold, user_id),
    )
    conn.commit()
    user = get_by_id(conn, user_id)
    return user is not None and user.locked_until == to_iso(lock_until)


def reset_failed_logins(conn: sqlite3.Connection, user_id: str) -> None:
    conn.execute(
        "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user_id,)
    )
    conn.commit()
