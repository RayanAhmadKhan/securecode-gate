"""Scan endpoints (Member A, FR-1). Skeleton stubs — see docs/contracts.md."""
from fastapi import APIRouter

from backend.app.errors import not_implemented

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("")
def submit_scan() -> None:
    not_implemented()


@router.get("")
def list_scans() -> None:
    not_implemented()


@router.get("/{scan_id}")
def get_scan(scan_id: str) -> None:
    not_implemented()


@router.get("/{scan_id}/findings")
def list_findings(scan_id: str) -> None:
    not_implemented()
