"""Report export endpoint (Dawood, FR-6). Contract: docs/contracts.md.

GET /api/scans/{id}/report?format=json|sarif

Security decisions:
- Analyst/admin only (viewers can read findings on screen but not take a file away); the role
  check is a dependency, so a denied request is audited as `access.denied` before anything loads.
- Malformed and unknown scan ids get the same generic 404 as the other scan endpoints.
- Only completed scans have a report; rejected/failed/queued scans answer 422 VALIDATION_ERROR.
- The download file name is built from the server-generated scan id only, never from the
  uploaded file name, so no user text reaches the Content-Disposition header.
- Snippets are redacted again by the report builders (defence in depth); responses are
  `Cache-Control: no-store` like every API response (SecurityMiddleware).
- Every export is audited as `report.export` with the format and how many findings left the server.
- Exports are rate limited per user (`export_rate_limit_per_minute`), checked before the scan is
  loaded: building a report reads every finding, so one account must not be able to hammer it.
  Hitting the limit is audited as `ratelimit.hit`.
"""
from __future__ import annotations

import json
import re
import sqlite3
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request, Response

from backend.app.auth.dependencies import client_ip, require_role
from backend.app.auth.rate_limit import get_limiter
from backend.app.auth.sessions import Session
from backend.app.config import Settings
from backend.app.db import audit_repo, findings_repo, scans_repo
from backend.app.db.connection import get_db
from backend.app.db.timeutil import to_iso, utcnow
from backend.app.errors import ApiError, ErrorCode
from backend.app.reports.json_report import build_json_report
from backend.app.reports.sarif_report import build_sarif_report

router = APIRouter(prefix="/scans", tags=["reports"])

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MEDIA_TYPES = {"json": "application/json", "sarif": "application/sarif+json"}


def _load_completed_scan(conn: sqlite3.Connection, scan_id: str) -> dict[str, Any]:
    scan = scans_repo.get(conn, scan_id) if _UUID.match(scan_id) else None
    if scan is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Not found.")
    if scan["status"] != "completed":
        raise ApiError(422, ErrorCode.VALIDATION_ERROR, "Reports are only available for completed scans.")
    return scan


def _enforce_rate_limit(request: Request, conn: sqlite3.Connection, session: Session) -> None:
    settings: Settings = request.app.state.settings
    limiter = get_limiter(request, "report_export", settings.export_rate_limit_per_minute)
    allowed, retry_after = limiter.hit(f"user:{session.user.id}")
    if not allowed:
        audit_repo.log_event(
            conn, session.user, "ratelimit.hit", ("route", "GET /api/scans/{id}/report"), "denied",
            client_ip(request), {"scope": "report_export"},
        )
        raise ApiError(
            429, ErrorCode.RATE_LIMITED, "Too many report exports. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )


def report_filename(scan_id: str, fmt: str) -> str:
    return f"securecode-gate-{scan_id}.{'sarif' if fmt == 'sarif' else 'json'}"


@router.get("/{scan_id}/report")
def export_report(
    scan_id: str,
    request: Request,
    format: Literal["json", "sarif"] = "json",  # noqa: A002 - the query parameter name is the contract
    session: Session = Depends(require_role("analyst", "admin")),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    _enforce_rate_limit(request, conn, session)
    scan = _load_completed_scan(conn, scan_id)
    findings = findings_repo.list_for_scan(conn, scan["id"])
    if format == "sarif":
        report = build_sarif_report(scan, findings)
    else:
        report = build_json_report(
            scan, findings, scans_repo.severity_summary(conn, scan["id"]),
            generated_at=to_iso(utcnow()), skipped_files=json.loads(scan.get("skipped_json") or "[]"),
        )

    suppressed = sum(1 for f in findings if f["status"] == "suppressed")
    audit_repo.log_event(
        conn, session.user, "report.export", ("scan", scan["id"]), "success", client_ip(request),
        {"format": format, "findings": len(findings), "suppressed": suppressed,
         "rule_config_version": scan["rule_config_version"]},
    )
    return Response(
        content=json.dumps(report, indent=2, ensure_ascii=False),
        media_type=MEDIA_TYPES[format],
        headers={"Content-Disposition": f'attachment; filename="{report_filename(scan["id"], format)}"'},
    )
