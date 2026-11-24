"""Scan endpoints (Rayan, FR-1 and FR-4 read side). Contract: docs/contracts.md.

POST /api/scans flow:
  auth + CSRF + role (dependencies, before any body byte is read)
  -> per-user rate limit
  -> receive the ZIP with a streaming size cap, computing sha256
  -> validate + extract into a uuid temp dir (backend/app/upload/safe_zip.py)
  -> scan row 'queued' with the CURRENT rule config version, audit scan.submit
  -> engine (run in a worker thread) -> findings and carried-over suppressions stored in one
     transaction -> 'completed', audit scan.completed
Rejected uploads are stored as 'rejected' with their error code (audit scan.submit + scan.rejected);
engine or storage errors mark the scan 'failed' (audit scan.failed) and return a generic
INTERNAL_ERROR. The temp dir is deleted in a `finally` block in every case.
"""
from __future__ import annotations

import json
import logging
import re
import shutil
import sqlite3
import time
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend.app.auth.dependencies import ANY_ROLE, client_ip, require_role
from backend.app.auth.rate_limit import get_limiter
from backend.app.auth.sessions import Session
from backend.app.config import Settings
from backend.app.db import audit_repo, findings_repo, rule_configs_repo, scans_repo, suppressions_repo
from backend.app.db.connection import get_db
from backend.app.db.timeutil import to_iso, utcnow
from backend.app.engine import ENGINE_VERSION
from backend.app.engine.runner import ScanResult, run_scan
from backend.app.errors import ApiError, ErrorCode
from backend.app.upload.receive import ReceivedUpload, receive_zip
from backend.app.upload.safe_zip import UploadRejected, validate_and_extract

logger = logging.getLogger("scg.scans")
router = APIRouter(prefix="/scans", tags=["scans"])

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ScanStatus = Literal["queued", "completed", "rejected", "failed"]
Severity = Literal["critical", "high", "medium", "low"]
Confidence = Literal["high", "medium", "low"]
FindingStatus = Literal["open", "suppressed"]


# --- helpers -----------------------------------------------------------------------------


def _not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Not found.")


def _load_scan(conn: sqlite3.Connection, scan_id: str) -> dict[str, Any]:
    """Malformed and unknown ids get the same generic 404."""
    scan = scans_repo.get(conn, scan_id) if _UUID.match(scan_id) else None
    if scan is None:
        raise _not_found()
    return scan


def _scan_json(conn: sqlite3.Connection, scan: dict[str, Any]) -> dict[str, Any]:
    body = dict(scan)
    body["skipped_files"] = json.loads(body.pop("skipped_json") or "[]")
    body["summary"] = scans_repo.severity_summary(conn, scan["id"])
    return body


def _elapsed_ms(start: float) -> int:
    return int((time.monotonic() - start) * 1000)


def _enforce_rate_limit(request: Request, conn: sqlite3.Connection, session: Session, ip: str | None) -> None:
    settings: Settings = request.app.state.settings
    limiter = get_limiter(request, "scan_upload", settings.scan_rate_limit_per_minute)
    allowed, retry_after = limiter.hit(f"user:{session.user.id}")
    if not allowed:
        audit_repo.log_event(
            conn, session.user, "ratelimit.hit", ("route", "POST /api/scans"), "denied", ip,
            {"scope": "scan_upload"},
        )
        raise ApiError(
            429, ErrorCode.RATE_LIMITED, "Too many uploads. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )


def _record_unfinished_upload(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    session: Session,
    ip: str | None,
    received: ReceivedUpload | None,
    rejection: UploadRejected | None,
    started_at: str,
    start: float,
) -> None:
    """Store and audit an upload that never reached the engine.

    With `rejection`: the upload broke a rule -> 'rejected' + scan.rejected.
    Without: an unexpected server error -> 'failed' / INTERNAL_ERROR + scan.failed.
    Either way every upload attempt that passed auth leaves a scan row and an audit trail.
    """
    filename = received.filename if received else ((rejection and rejection.filename) or "(unknown)")
    sha256 = received.sha256 if received else ((rejection and rejection.sha256) or "")
    size = received.size_bytes if received else ((rejection and rejection.size_bytes) or 0)
    status, code = ("rejected", rejection.code) if rejection else ("failed", ErrorCode.INTERNAL_ERROR)
    scans_repo.insert(
        conn, scan_id=scan_id, owner_id=session.user.id, original_filename=filename, sha256=sha256,
        size_bytes=size, status=status, error_code=code, engine_version=ENGINE_VERSION,
        started_at=started_at, finished_at=to_iso(utcnow()), duration_ms=_elapsed_ms(start),
    )
    target = ("scan", scan_id)
    audit_repo.log_event(conn, session.user, "scan.submit", target, "success", ip,
                         {"filename": filename, "size_bytes": size, "sha256": sha256})
    if rejection:
        audit_repo.log_event(conn, session.user, "scan.rejected", target, "denied", ip,
                             {"error_code": str(code), "filename": filename})
    else:
        audit_repo.log_event(conn, session.user, "scan.failed", target, "error", ip,
                             {"error_code": str(code), "filename": filename})


def _skipped(result: ScanResult) -> list[dict[str, str]]:
    return [{"path": s.path[:300], "reason": s.reason} for s in result.skipped]


# --- POST /api/scans -----------------------------------------------------------------------


@router.post("", status_code=201)
async def submit_scan(
    request: Request,
    session: Session = Depends(require_role("analyst", "admin")),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    settings: Settings = request.app.state.settings
    ip = client_ip(request)
    _enforce_rate_limit(request, conn, session, ip)

    scan_id = str(uuid.uuid4())
    started_at = to_iso(utcnow())
    start = time.monotonic()
    workdir = settings.upload_tmp_dir / f"scan-{uuid.uuid4().hex}"  # server-generated, never user input
    received: ReceivedUpload | None = None
    try:
        workdir.mkdir(parents=True, mode=0o700)
        try:
            received = await receive_zip(request, workdir / "upload.zip", settings.max_zip_bytes)
            project = await run_in_threadpool(validate_and_extract, received.path, workdir / "src", settings)
        except UploadRejected as rejection:
            _record_unfinished_upload(conn, scan_id=scan_id, session=session, ip=ip, received=received,
                                      rejection=rejection, started_at=started_at, start=start)
            raise ApiError(rejection.status, rejection.code, rejection.message) from None
        except (ApiError, StarletteHTTPException):
            raise  # malformed request (no file field, broken multipart): a 4xx, not a scan
        except Exception:
            logger.exception("upload %s failed before scanning", scan_id)
            _record_unfinished_upload(conn, scan_id=scan_id, session=session, ip=ip, received=received,
                                      rejection=None, started_at=started_at, start=start)
            raise ApiError(500, ErrorCode.INTERNAL_ERROR, "The scan failed. Please try again later.") from None

        version, config = rule_configs_repo.get_current(conn)
        scans_repo.insert(
            conn, scan_id=scan_id, owner_id=session.user.id, original_filename=received.filename,
            sha256=received.sha256, size_bytes=received.size_bytes, status="queued",
            rule_config_version=version, engine_version=ENGINE_VERSION, started_at=started_at,
        )
        target = ("scan", scan_id)
        audit_repo.log_event(conn, session.user, "scan.submit", target, "success", ip,
                             {"filename": received.filename, "size_bytes": received.size_bytes,
                              "sha256": received.sha256})

        try:
            result = await run_in_threadpool(run_scan, project.root, config)
            # One transaction: if anything below fails, no finding of this scan is kept, so a
            # 'failed' scan never shows partial results.
            with conn:
                stored = findings_repo.insert_many(conn, scan_id, result.findings)
                # FR-5: a suppression follows the code (fingerprint) into every later scan.
                carried_over = suppressions_repo.apply_to_scan(conn, scan_id)
        except Exception:
            logger.exception("scan %s failed", scan_id)  # details stay in the server log
            scans_repo.finish(conn, scan_id, status="failed", error_code=ErrorCode.INTERNAL_ERROR,
                              finished_at=to_iso(utcnow()), duration_ms=_elapsed_ms(start),
                              file_count=project.file_count, files_ignored=project.files_ignored)
            audit_repo.log_event(conn, session.user, "scan.failed", target, "error", ip,
                                 {"error_code": "INTERNAL_ERROR"})
            raise ApiError(500, ErrorCode.INTERNAL_ERROR, "The scan failed. Please try again later.") from None

        duration = _elapsed_ms(start)
        scans_repo.finish(conn, scan_id, status="completed", finished_at=to_iso(utcnow()), duration_ms=duration,
                          file_count=project.file_count, files_ignored=project.files_ignored,
                          skipped=_skipped(result))
        audit_repo.log_event(conn, session.user, "scan.completed", target, "success", ip,
                             {"findings": stored, "suppressed_by_earlier_decision": carried_over,
                              "file_count": project.file_count, "skipped": len(result.skipped),
                              "rule_config_version": version, "duration_ms": duration})
        return _scan_json(conn, scans_repo.get(conn, scan_id))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)  # we never keep uploaded source code


# --- read endpoints (all roles) -------------------------------------------------------------


@router.get("")
def list_scans(
    status: ScanStatus | None = None,
    q: str | None = Query(None, max_length=100),
    limit: int = Query(100, ge=1, le=scans_repo.MAX_LIST_LIMIT),
    _: Session = Depends(require_role(*ANY_ROLE)),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    scans = scans_repo.list_scans(conn, status=status, query=q or None, limit=limit)
    return {"items": [_scan_json(conn, scan) for scan in scans]}


@router.get("/{scan_id}")
def get_scan(
    scan_id: str,
    _: Session = Depends(require_role(*ANY_ROLE)),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    return _scan_json(conn, _load_scan(conn, scan_id))


@router.get("/{scan_id}/findings")
def list_findings(
    scan_id: str,
    severity: Severity | None = None,
    confidence: Confidence | None = None,
    rule_id: str | None = Query(None, pattern=r"^[A-Z]{2,4}\d{3}$"),
    status: FindingStatus | None = None,
    _: Session = Depends(require_role(*ANY_ROLE)),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    _load_scan(conn, scan_id)
    items = findings_repo.list_for_scan(
        conn, scan_id, severity=severity, confidence=confidence, rule_id=rule_id, status=status
    )
    return {"items": items}
