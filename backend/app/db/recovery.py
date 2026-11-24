"""Startup recovery: run once when the server starts, before it accepts requests."""
from __future__ import annotations

import logging
from pathlib import Path

from backend.app.db import audit_repo, scans_repo
from backend.app.db.connection import connect
from backend.app.db.timeutil import to_iso, utcnow

logger = logging.getLogger("scg.recovery")


def recover_interrupted_scans(db_path: Path | str) -> list[str]:
    """Mark scans left 'queued' by a crash or restart as failed / INTERNAL_ERROR, and audit each.

    A scan only stays 'queued' while a request is running it; at startup no request is, so any
    such scan was interrupted and would otherwise show "in progress" forever.
    """
    conn = connect(db_path)
    try:
        ids = scans_repo.fail_interrupted(conn, to_iso(utcnow()))
        for scan_id in ids:
            audit_repo.log_event(
                conn, None, "scan.failed", ("scan", scan_id), "error", None,
                {"error_code": "INTERNAL_ERROR", "reason": "interrupted by a server restart"},
            )
    finally:
        conn.close()
    if ids:
        logger.warning("marked %d interrupted scan(s) as failed", len(ids))
    return ids
