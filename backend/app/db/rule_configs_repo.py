"""Rule config versions. Rows are never updated (a trigger enforces it); each change is a new version.

The first scan creates version 1 from the engine's registered rules if no config exists yet, and
records that as a `config.change` audit event, so every scan always points at a stored version.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from backend.app.db import audit_repo
from backend.app.db.timeutil import to_iso, utcnow


def default_config() -> dict[str, Any]:
    """Every registered rule enabled at its default severity; report all confidences.

    Single source of truth: the engine's rule_config.default_config().
    """
    from backend.app.engine.rule_config import default_config as engine_default  # local: keeps db/ import-light

    return engine_default()


def _latest(conn: sqlite3.Connection) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT version, config_json FROM rule_configs ORDER BY version DESC LIMIT 1"
    ).fetchone()


def get_current(conn: sqlite3.Connection) -> tuple[int, dict[str, Any]]:
    """(version, config) of the newest rule config, creating the default version 1 if needed."""
    row = _latest(conn)
    if row is None:
        cursor = conn.execute(
            "INSERT OR IGNORE INTO rule_configs (version, config_json, changed_by, changed_at, change_note) "
            "VALUES (1, ?, NULL, ?, ?)",
            (json.dumps(default_config(), sort_keys=True), to_iso(utcnow()), "Default configuration"),
        )
        conn.commit()
        if cursor.rowcount == 1:  # only the request that actually created it logs it
            audit_repo.log_event(
                conn, None, "config.change", ("rule_config", "1"), "success", None,
                {"version": 1, "source": "default"},
            )
        row = _latest(conn)
    return int(row["version"]), json.loads(row["config_json"])


def get_current_details(conn: sqlite3.Connection) -> dict[str, Any]:
    """The current version with who changed it, when, and why (creating v1 if needed)."""
    version, config = get_current(conn)
    row = conn.execute(
        "SELECT r.changed_at, r.change_note, u.username AS changed_by "
        "FROM rule_configs r LEFT JOIN users u ON u.id = r.changed_by WHERE r.version = ?",
        (version,),
    ).fetchone()
    return {"version": version, "config": config, **dict(row)}


def insert_version(conn: sqlite3.Connection, config: dict[str, Any], user_id: str, change_note: str) -> int:
    """Store `config` as a NEW version (max + 1); existing versions are never updated.

    The version number is computed inside the INSERT; if two admins save at the same moment
    one gets a primary-key conflict and simply retries with the next number.
    """
    for _attempt in range(5):
        try:
            with conn:
                version = conn.execute("SELECT COALESCE(MAX(version), 0) + 1 FROM rule_configs").fetchone()[0]
                stored = {**config, "version": version}
                conn.execute(
                    "INSERT INTO rule_configs (version, config_json, changed_by, changed_at, change_note) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (version, json.dumps(stored, sort_keys=True), user_id, to_iso(utcnow()), change_note),
                )
            return int(version)
        except sqlite3.IntegrityError:
            continue
    raise RuntimeError("could not allocate a rule config version")
