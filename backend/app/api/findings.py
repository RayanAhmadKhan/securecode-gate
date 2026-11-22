"""Suppression endpoints (Member A, FR-5). Skeleton stubs — see docs/contracts.md."""
from fastapi import APIRouter

from backend.app.errors import not_implemented

router = APIRouter(prefix="/findings", tags=["findings"])


@router.post("/{finding_id}/suppress")
def suppress(finding_id: str) -> None:
    not_implemented()


@router.post("/{finding_id}/unsuppress")
def unsuppress(finding_id: str) -> None:
    not_implemented()
