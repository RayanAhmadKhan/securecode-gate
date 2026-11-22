"""Admin endpoints (Member A). Stubs, but the whole router is admin-only — see docs/contracts.md."""
from fastapi import APIRouter, Depends

from backend.app.auth.dependencies import require_role
from backend.app.errors import not_implemented

# Router-level dependency: every current and future /admin route requires the admin role.
router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(require_role("admin"))])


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
