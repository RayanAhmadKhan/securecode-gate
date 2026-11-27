"""Sessions table repository. `id` is always the sha256 of the token, never the token."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass


@dataclass(frozen=True)
class SessionRow:
    id: str
    user_id: str
    csrf_token: str
    created_at: str
    expires_at: str


def insert(
    conn: sqlite3.Connection,
    session_id: str,
    user_id: str,
    csrf_token: str,
    created_at: str,
    expires_at: str,
) -> None:
    conn.execute(
        "INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
        (session_id, user_id, csrf_token, created_at, expires_at),
    )
    conn.commit()


def get(conn: sqlite3.Connection, session_id: str) -> SessionRow | None:
    row = conn.execute(
        "SELECT id, user_id, csrf_token, created_at, expires_at FROM sessions WHERE id = ?",
        (session_id,),
    ).fetchone()
    return SessionRow(**dict(row)) if row is not None else None


def update_expiry(conn: sqlite3.Connection, session_id: str, expires_at: str) -> None:
    conn.execute("UPDATE sessions SET expires_at = ? WHERE id = ?", (expires_at, session_id))
    conn.commit()


def delete(conn: sqlite3.Connection, session_id: str) -> None:
    conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
    conn.commit()


def delete_for_user(conn: sqlite3.Connection, user_id: str) -> int:
    """Sign a user out everywhere. Returns how many sessions were ended."""
    count = conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,)).rowcount
    conn.commit()
    return count


def delete_expired(conn: sqlite3.Connection, now_iso: str) -> None:
    conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso,))
    conn.commit()
