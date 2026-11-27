"""Startup recovery: run once when the server starts, before it accepts requests."""
from __future__ import annotations

import logging
import re
import shutil
from pathlib import Path

from backend.app.db import audit_repo, scans_repo
from backend.app.db.connection import connect
from backend.app.db.timeutil import to_iso, utcnow

logger = logging.getLogger("scg.recovery")

# The only names the upload handler creates (api/scans.py: f"scan-{uuid4().hex}").
_SCAN_WORKDIR = re.compile(r"scan-[0-9a-f]{32}")


def remove_leftover_uploads(upload_tmp_dir: Path) -> int:
    """Delete upload work folders left behind by a crash. Returns how many were removed.

    Each upload is extracted into its own `scan-<hex>` folder and deleted when the request ends,
    but a killed server never reaches that `finally`, so the uploaded source code would stay on
    disk; we promise not to keep it. At startup no request is running, so every such folder is
    stale. Only names the server itself generates are touched, so a misconfigured
    SCG_UPLOAD_TMP_DIR pointing at a shared folder can't make this delete anything else.
    Symlinked entries are skipped, never followed.
    """
    if not upload_tmp_dir.is_dir():
        return 0
    removed = 0
    for entry in upload_tmp_dir.iterdir():
        if _SCAN_WORKDIR.fullmatch(entry.name) and entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, ignore_errors=True)
            removed += not entry.exists()
    if removed:
        logger.warning("removed %d upload folder(s) left behind by an earlier crash", removed)
    return removed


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
