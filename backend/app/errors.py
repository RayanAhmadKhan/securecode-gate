"""Stable API error codes and the single error response shape.

Every error leaving the API is `{"error": {"code": ..., "message": ...}}`. Messages are
fixed, human-readable strings chosen by our code — never exception text, stack traces,
SQL, file paths, or user input echoed back.
"""
from __future__ import annotations

from enum import StrEnum
from typing import NoReturn

from fastapi.responses import JSONResponse


class ErrorCode(StrEnum):
    AUTH_REQUIRED = "AUTH_REQUIRED"
    INVALID_CREDENTIALS = "INVALID_CREDENTIALS"
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"
    FORBIDDEN = "FORBIDDEN"
    CSRF_FAILED = "CSRF_FAILED"
    RATE_LIMITED = "RATE_LIMITED"
    NOT_FOUND = "NOT_FOUND"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    UPLOAD_NOT_ZIP = "UPLOAD_NOT_ZIP"
    UPLOAD_TOO_LARGE = "UPLOAD_TOO_LARGE"
    ZIP_BOMB_SUSPECTED = "ZIP_BOMB_SUSPECTED"
    ZIP_PATH_TRAVERSAL = "ZIP_PATH_TRAVERSAL"
    ZIP_SYMLINK = "ZIP_SYMLINK"
    ZIP_TOO_MANY_FILES = "ZIP_TOO_MANY_FILES"
    ZIP_CORRUPT = "ZIP_CORRUPT"
    NO_SUPPORTED_FILES = "NO_SUPPORTED_FILES"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    # Temporary: returned by skeleton stubs until each endpoint is implemented.
    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"


class ApiError(Exception):
    """Raise anywhere in a request to return a stable error response."""

    def __init__(
        self,
        status_code: int,
        code: ErrorCode,
        message: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = headers


def error_response(
    status_code: int, code: str, message: str, headers: dict[str, str] | None = None
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": str(code), "message": message}},
        headers=headers,
    )


def not_implemented() -> NoReturn:
    raise ApiError(501, ErrorCode.NOT_IMPLEMENTED, "This endpoint is not implemented yet.")
