"""Auth endpoints (Member A). Skeleton stubs — see docs/contracts.md for the real contract."""
from fastapi import APIRouter

from backend.app.errors import ApiError, ErrorCode, not_implemented

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login")
def login() -> None:
    not_implemented()


@router.post("/logout")
def logout() -> None:
    not_implemented()


@router.get("/me")
def me() -> None:
    # No session system exists yet, so nobody can be authenticated: fail closed.
    raise ApiError(401, ErrorCode.AUTH_REQUIRED, "Authentication required.")
