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
    """Every registered rule enabled at its default severity; report all confidences."""
    from backend.app.engine.rules import all_rules  # engine import kept local to this helper

    return {
        "version": 1,
        "min_confidence": "low",
        "rules": {rule.id: {"enabled": True, "severity": rule.default_severity} for rule in all_rules()},
    }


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
