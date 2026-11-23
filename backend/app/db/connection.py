"""SQLite connection helpers and schema initialization.

Security decisions:
- Foreign keys are enforced on every connection (SQLite leaves them off by default).
- One short-lived connection per request (`get_db`), never a shared global connection.
- Repositories must use `?` placeholders only — never f-strings or concatenation in SQL.
"""
from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

from fastapi import Request

SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def connect(db_path: Path | str) -> sqlite3.Connection:
    # check_same_thread=False: FastAPI may run a dependency's setup and teardown on
    # different worker threads. Safe because each connection serves exactly one request.
    conn = sqlite3.connect(db_path, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: Path | str) -> None:
    """Create the database file and apply schema.sql (idempotent)."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        _add_missing_columns(conn)
        conn.commit()
    finally:
        conn.close()


# Columns added after the first schema version. `CREATE TABLE IF NOT EXISTS` does not change
# an existing table, so databases created earlier get them here. Fixed statements only.
_SCAN_COLUMN_MIGRATIONS = (
    ("files_ignored", "ALTER TABLE scans ADD COLUMN files_ignored INTEGER NOT NULL DEFAULT 0"),
    ("skipped_json", "ALTER TABLE scans ADD COLUMN skipped_json TEXT NOT NULL DEFAULT '[]'"),
)


def _add_missing_columns(conn: sqlite3.Connection) -> None:
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
    for column, statement in _SCAN_COLUMN_MIGRATIONS:
        if column not in existing:
            conn.execute(statement)


def get_db(request: Request) -> Iterator[sqlite3.Connection]:
    """FastAPI dependency: a connection to the app's DB, closed after the request.

    Repositories commit their own writes, so audit events are stored even when the
    request itself ends in an error.
    """
    conn = connect(request.app.state.settings.db_path)
    try:
        yield conn
    finally:
        conn.close()
