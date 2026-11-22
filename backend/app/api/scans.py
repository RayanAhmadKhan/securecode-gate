"""Scan endpoints (Member A, FR-1). Stubs, but already behind auth/role checks — see docs/contracts.md."""
from fastapi import APIRouter, Depends

from backend.app.auth.dependencies import ANY_ROLE, require_role
from backend.app.errors import not_implemented

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", dependencies=[Depends(require_role("analyst", "admin"))])
def submit_scan() -> None:
    not_implemented()


@router.get("", dependencies=[Depends(require_role(*ANY_ROLE))])
def list_scans() -> None:
    not_implemented()


@router.get("/{scan_id}", dependencies=[Depends(require_role(*ANY_ROLE))])
def get_scan(scan_id: str) -> None:
    not_implemented()


@router.get("/{scan_id}/findings", dependencies=[Depends(require_role(*ANY_ROLE))])
def list_findings(scan_id: str) -> None:
    not_implemented()
