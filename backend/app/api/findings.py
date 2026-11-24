"""Suppression endpoints (Rayan, FR-5). Contract: docs/contracts.md.

Security decisions:
- Suppress: analyst/admin. Un-suppress: admin only. Both are state-changing, so `get_session`
  also checks the CSRF token.
- The request must carry `"confirm": true` and a written reason (10-500 characters after trimming),
  so a suppression is always a deliberate, explained decision.
- Suppressions apply by fingerprint and are never deleted; un-suppressing revokes the record and
  keeps it as history. Both actions are audited with who and why.
- Unknown and malformed finding ids get the same generic 404.
"""
from __future__ import annotations

import re
import sqlite3
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator

from backend.app.auth.dependencies import client_ip, require_role
from backend.app.auth.sessions import Session
from backend.app.db import audit_repo, findings_repo, suppressions_repo
from backend.app.db.connection import get_db
from backend.app.errors import ApiError, ErrorCode

router = APIRouter(prefix="/findings", tags=["findings"])

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")  # newlines and tabs are fine

Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=500)]


class SuppressRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: Reason
    confirm: Literal[True]

    @field_validator("reason")
    @classmethod
    def no_control_characters(cls, value: str) -> str:
        if _CONTROL.search(value):
            raise ValueError("control characters are not allowed")
        return value


class ConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: Literal[True]


def _load_finding(conn: sqlite3.Connection, finding_id: str) -> dict[str, Any]:
    finding = findings_repo.get(conn, finding_id) if _UUID.match(finding_id) else None
    if finding is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Not found.")
    return finding


@router.post("/{finding_id}/suppress")
def suppress(
    finding_id: str,
    body: SuppressRequest,
    request: Request,
    session: Session = Depends(require_role("analyst", "admin")),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    finding = _load_finding(conn, finding_id)
    try:
        affected = suppressions_repo.suppress(
            conn, finding_id=finding["id"], fingerprint=finding["fingerprint"], reason=body.reason,
            user_id=session.user.id,
        )
    except suppressions_repo.AlreadySuppressed:
        raise ApiError(422, ErrorCode.VALIDATION_ERROR, "This finding is already suppressed.") from None
    audit_repo.log_event(
        conn, session.user, "finding.suppress", ("finding", finding["id"]), "success", client_ip(request),
        {"scan_id": finding["scan_id"], "rule_id": finding["rule_id"], "fingerprint": finding["fingerprint"],
         "reason": body.reason, "findings_affected": affected},
    )
    return findings_repo.get(conn, finding["id"])


@router.post("/{finding_id}/unsuppress")
def unsuppress(
    finding_id: str,
    body: ConfirmRequest,
    request: Request,
    session: Session = Depends(require_role("admin")),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    finding = _load_finding(conn, finding_id)
    active = suppressions_repo.active_for_fingerprint(conn, finding["fingerprint"])
    affected = suppressions_repo.revoke(conn, fingerprint=finding["fingerprint"], user_id=session.user.id)
    if affected < 0:
        raise ApiError(422, ErrorCode.VALIDATION_ERROR, "This finding is not suppressed.")
    audit_repo.log_event(
        conn, session.user, "finding.unsuppress", ("finding", finding["id"]), "success", client_ip(request),
        {"scan_id": finding["scan_id"], "rule_id": finding["rule_id"], "fingerprint": finding["fingerprint"],
         "original_reason": active["reason"] if active else None,
         "suppressed_by": active["created_by_username"] if active else None, "findings_affected": affected},
    )
    return findings_repo.get(conn, finding["id"])
