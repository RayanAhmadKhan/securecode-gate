"""FastAPI app factory: routers, error handling, security headers, static frontend.

Run from the project root: `uvicorn backend.app.main:app`
"""
from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.app.api import admin, auth, findings, reports, scans
from backend.app.config import FRONTEND_DIR, Settings, load_settings
from backend.app.db.connection import init_db
from backend.app.db.recovery import recover_interrupted_scans, remove_leftover_uploads
from backend.app.engine import ENGINE_VERSION
from backend.app.errors import ApiError, ErrorCode, error_response

logger = logging.getLogger("scg")

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

# Framework-raised HTTP errors (unknown route, wrong method, ...) mapped to stable codes.
_HTTP_STATUS_TO_CODE = {
    401: ErrorCode.AUTH_REQUIRED,
    403: ErrorCode.FORBIDDEN,
    404: ErrorCode.NOT_FOUND,
    405: ErrorCode.NOT_FOUND,
    413: ErrorCode.UPLOAD_TOO_LARGE,
    429: ErrorCode.RATE_LIMITED,
}


class SecurityMiddleware:
    """Adds security headers to every HTTP response and turns any unhandled exception
    into a generic INTERNAL_ERROR. Exception details go to the server log only.

    Written as plain ASGI middleware (not BaseHTTPMiddleware) so the headers are also
    present on the 500 response it produces.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        started = False
        is_api = scope["path"].startswith("/api/")

        async def send_with_headers(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    headers[name] = value
                if is_api:
                    headers["Cache-Control"] = "no-store"  # API data must not sit in caches
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        except Exception:
            logger.exception("Unhandled error on %s %s", scope.get("method"), scope["path"])
            if started:
                raise
            response = error_response(500, ErrorCode.INTERNAL_ERROR, "An internal error occurred.")
            await response(scope, receive, send_with_headers)


def _register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def handle_api_error(_: Request, exc: ApiError):
        return error_response(exc.status_code, exc.code, exc.message, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_: Request, exc: RequestValidationError):
        # Name only the failing fields; never echo submitted values (they may be passwords).
        # Only names our models define are shown: an unknown key or a nested dict key (e.g. a
        # rule id under config.rules) was chosen by the client, so it is never reflected back.
        fields = set()
        for err in exc.errors():
            loc = [p for p in err.get("loc", ()) if p != "body"]
            if err.get("type") == "extra_forbidden":
                fields.add("unexpected field")
            elif loc and loc[0] in ("query", "path", "header", "cookie"):
                fields.add(".".join(str(p) for p in loc[:2]))
            elif loc and isinstance(loc[0], str):
                fields.add(loc[0])
        detail = ", ".join(sorted(fields)) or "request body"
        return error_response(422, ErrorCode.VALIDATION_ERROR, f"Invalid input: {detail}.")

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(_: Request, exc: StarletteHTTPException):
        if exc.status_code >= 500:
            return error_response(500, ErrorCode.INTERNAL_ERROR, "An internal error occurred.")
        code = _HTTP_STATUS_TO_CODE.get(exc.status_code, ErrorCode.VALIDATION_ERROR)
        message = "Not found." if code == ErrorCode.NOT_FOUND else "Request could not be processed."
        return error_response(exc.status_code, code, message)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the app. Tests pass their own Settings (temp DB); uvicorn uses the env."""
    settings = settings or load_settings()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        init_db(settings.db_path)
        recover_interrupted_scans(settings.db_path)  # scans left 'queued' by a crash -> failed
        settings.upload_tmp_dir.mkdir(parents=True, exist_ok=True)
        remove_leftover_uploads(settings.upload_tmp_dir)  # source code a crash left on disk
        yield

    # Interactive API docs are disabled: they load scripts from a CDN (blocked by our CSP)
    # and publish the full attack surface.
    app = FastAPI(
        title="SecureCode Gate",
        version=ENGINE_VERSION,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings

    _register_error_handlers(app)
    app.add_middleware(SecurityMiddleware)

    for module in (auth, scans, findings, reports, admin):
        app.include_router(module.router, prefix="/api")

    # Mounted last so every /api route takes precedence over static files.
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
    return app


app = create_app()
