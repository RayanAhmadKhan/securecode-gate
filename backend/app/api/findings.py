"""Suppression endpoints (Member A, FR-5). Stubs, but already behind auth/role checks — see docs/contracts.md."""
from fastapi import APIRouter, Depends

from backend.app.auth.dependencies import require_role
from backend.app.errors import not_implemented

router = APIRouter(prefix="/findings", tags=["findings"])


@router.post("/{finding_id}/suppress", dependencies=[Depends(require_role("analyst", "admin"))])
def suppress(finding_id: str) -> None:
    not_implemented()


@router.post("/{finding_id}/unsuppress", dependencies=[Depends(require_role("admin"))])
def unsuppress(finding_id: str) -> None:
    not_implemented()
