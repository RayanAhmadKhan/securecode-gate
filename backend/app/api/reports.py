"""Report export endpoint (Member C, FR-6). Stub, but already behind auth/role checks — see docs/contracts.md."""
from fastapi import APIRouter, Depends

from backend.app.auth.dependencies import require_role
from backend.app.errors import not_implemented

router = APIRouter(prefix="/scans", tags=["reports"])


@router.get("/{scan_id}/report", dependencies=[Depends(require_role("analyst", "admin"))])
def export_report(scan_id: str) -> None:
    not_implemented()
