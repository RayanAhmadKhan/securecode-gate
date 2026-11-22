"""Report export endpoint (Member C, FR-6). Skeleton stub — see docs/contracts.md."""
from fastapi import APIRouter

from backend.app.errors import not_implemented

router = APIRouter(prefix="/scans", tags=["reports"])


@router.get("/{scan_id}/report")
def export_report(scan_id: str) -> None:
    not_implemented()
