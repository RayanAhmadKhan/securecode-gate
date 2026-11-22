"""Admin endpoints (Member A). Skeleton stubs — see docs/contracts.md."""
from fastapi import APIRouter

from backend.app.errors import not_implemented

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/rules")
def get_rules() -> None:
    not_implemented()


@router.put("/rules")
def update_rules() -> None:
    not_implemented()


@router.get("/audit")
def list_audit() -> None:
    not_implemented()


@router.post("/users")
def create_user() -> None:
    not_implemented()
