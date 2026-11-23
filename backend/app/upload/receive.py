"""Receive the multipart upload with a hard size cap applied WHILE the body streams in.

Security decisions:
- The scans endpoint takes no `File(...)` parameter, so FastAPI does not read the body before
  authentication, CSRF and role checks run. The body is only read here, after them.
- A declared `Content-Length` above the limit is rejected before reading anything.
- Without a usable Content-Length (chunked upload), every received chunk is counted and the
  read is aborted as soon as the total passes the limit. Nothing unbounded reaches memory or disk.
- The file part is copied in 64 KB chunks into a server-named file while its sha256 and size
  are computed. The client's filename is never used as a path; it is only kept, sanitised,
  for display.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from starlette.datastructures import UploadFile
from starlette.requests import Request
from starlette.types import Message

from backend.app.errors import ApiError, ErrorCode
from backend.app.upload.safe_zip import CHUNK_SIZE, UploadRejected

# Room for the multipart boundaries and part headers around the file itself.
MULTIPART_OVERHEAD = 64 * 1024
MAX_FILENAME_LENGTH = 200
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class ReceivedUpload:
    filename: str
    path: Path
    size_bytes: int
    sha256: str


class _BodyTooLarge(Exception):
    pass


def sanitize_filename(raw: str | None) -> str:
    """Display-only name: last path component, no control characters, length-capped."""
    name = (raw or "").replace("\\", "/").split("/")[-1]
    name = _CONTROL_CHARS.sub("", name).strip()
    if len(name) > MAX_FILENAME_LENGTH:
        name = name[: MAX_FILENAME_LENGTH - 3] + "..."
    return name or "upload.zip"


def _declared_length(request: Request) -> int | None:
    raw = request.headers.get("content-length")
    try:
        return int(raw) if raw is not None else None
    except ValueError:
        return None


async def receive_zip(request: Request, dest: Path, max_zip_bytes: int) -> ReceivedUpload:
    """Read the `file` form field into `dest`. Raises UploadRejected or ApiError(VALIDATION_ERROR)."""
    max_body = max_zip_bytes + MULTIPART_OVERHEAD
    declared = _declared_length(request)
    if declared is not None and declared > max_body:
        rejection = UploadRejected(ErrorCode.UPLOAD_TOO_LARGE)
        rejection.size_bytes = declared
        raise rejection

    received = 0
    original_receive = request.receive

    async def limited_receive() -> Message:
        nonlocal received
        message = await original_receive()
        if message["type"] == "http.request":
            received += len(message.get("body", b""))
            if received > max_body:
                raise _BodyTooLarge()
        return message

    limited = Request(request.scope, limited_receive)
    try:
        form = await limited.form(max_files=1, max_fields=1)
    except _BodyTooLarge:
        rejection = UploadRejected(ErrorCode.UPLOAD_TOO_LARGE)
        rejection.size_bytes = received
        raise rejection from None

    try:
        upload = form.get("file")
        if not isinstance(upload, UploadFile):
            raise ApiError(422, ErrorCode.VALIDATION_ERROR, "Invalid input: a ZIP file is required in the 'file' field.")
        filename = sanitize_filename(upload.filename)
        digest = hashlib.sha256()
        size = 0
        with dest.open("xb") as out:
            while chunk := await upload.read(CHUNK_SIZE):
                size += len(chunk)
                if size > max_zip_bytes:
                    rejection = UploadRejected(ErrorCode.UPLOAD_TOO_LARGE)
                    rejection.filename = filename
                    rejection.size_bytes = size
                    raise rejection
                digest.update(chunk)
                out.write(chunk)
        return ReceivedUpload(filename, dest, size, digest.hexdigest())
    finally:
        await form.close()  # deletes Starlette's spooled temp file for the part
