"""Safe ZIP validation and extraction (FR-1).

Every check runs BEFORE anything is written, using the ZIP's central directory, and the
risky ones are repeated while extracting because headers can lie:

- magic bytes `PK\\x03\\x04` (not just the .zip extension)            -> UPLOAD_NOT_ZIP
- unreadable / truncated / encrypted / unsupported compression          -> ZIP_CORRUPT
- more than `max_zip_entries` entries                                   -> ZIP_TOO_MANY_FILES
- absolute paths, `..` segments, drive letters, `:` (NTFS streams),
  control characters, or a resolved path outside the target directory  -> ZIP_PATH_TRAVERSAL
- symlink entries (Unix mode bits)                                      -> ZIP_SYMLINK
- an entry whose compression ratio exceeds `max_compression_ratio`,
  or that inflates to more bytes than its header declared               -> ZIP_BOMB_SUSPECTED
- declared or actually written total above `max_uncompressed_bytes`    -> UPLOAD_TOO_LARGE
- no .py/.js/.mjs/.cjs file at all                                      -> NO_SUPPORTED_FILES

Only analysable source files are extracted (others are counted and skipped), into a
directory the caller created with a server-generated name. The caller deletes it in a
`finally` block; we never keep uploaded source code.
"""
from __future__ import annotations

import re
import stat
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from backend.app.config import ANALYZED_EXTENSIONS, ZIP_MAGIC, Settings
from backend.app.errors import ErrorCode

CHUNK_SIZE = 64 * 1024

_DRIVE_LETTER = re.compile(r"^[A-Za-z]:")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

_STATUS = {
    ErrorCode.UPLOAD_NOT_ZIP: 415,
    ErrorCode.UPLOAD_TOO_LARGE: 413,
}
_MESSAGES = {
    ErrorCode.UPLOAD_NOT_ZIP: "The uploaded file is not a ZIP archive.",
    ErrorCode.UPLOAD_TOO_LARGE: "The upload is too large (max 10 MB, 50 MB uncompressed).",
    ErrorCode.ZIP_BOMB_SUSPECTED: "The ZIP was rejected: an entry expands far more than normal (possible zip bomb).",
    ErrorCode.ZIP_PATH_TRAVERSAL: "The ZIP was rejected: it contains an unsafe file path.",
    ErrorCode.ZIP_SYMLINK: "The ZIP was rejected: it contains a symbolic link.",
    ErrorCode.ZIP_TOO_MANY_FILES: "The ZIP was rejected: it contains too many entries.",
    ErrorCode.ZIP_CORRUPT: "The ZIP file is damaged or uses an unsupported format.",
    ErrorCode.NO_SUPPORTED_FILES: "The ZIP contains no .py, .js, .mjs or .cjs files to scan.",
}


class UploadRejected(Exception):
    """An upload that fails validation. Carries a stable error code and a fixed message.

    `filename`, `size_bytes` and `sha256` are filled in by the receiving code when known, so
    the rejected scan row can still record them.
    """

    def __init__(self, code: ErrorCode) -> None:
        super().__init__(code)
        self.code = code
        self.status = _STATUS.get(code, 400)
        self.message = _MESSAGES[code]
        self.filename: str | None = None
        self.size_bytes: int | None = None
        self.sha256: str | None = None


@dataclass(frozen=True)
class ExtractedProject:
    root: Path
    file_count: int  # analysable files extracted
    files_ignored: int  # other files counted but not extracted
    uncompressed_bytes: int  # bytes actually written


def has_zip_magic(path: Path) -> bool:
    with path.open("rb") as handle:
        return handle.read(len(ZIP_MAGIC)) == ZIP_MAGIC


def safe_entry_name(raw: str) -> str:
    """Return the entry name as a clean relative POSIX path, or raise ZIP_PATH_TRAVERSAL."""
    if not raw or _CONTROL_CHARS.search(raw):
        raise UploadRejected(ErrorCode.ZIP_PATH_TRAVERSAL)
    name = raw.replace("\\", "/")  # some Windows tools write backslashes
    if name.startswith("/") or _DRIVE_LETTER.match(name) or ":" in name:
        raise UploadRejected(ErrorCode.ZIP_PATH_TRAVERSAL)
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if not parts or ".." in parts:
        raise UploadRejected(ErrorCode.ZIP_PATH_TRAVERSAL)
    return "/".join(parts)


def is_symlink(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(info.external_attr >> 16)


def _ratio_too_high(info: zipfile.ZipInfo, max_ratio: int) -> bool:
    if info.file_size == 0:
        return False
    if info.compress_size == 0:
        return True
    return info.file_size / info.compress_size > max_ratio


def validate_and_extract(zip_path: Path, dest: Path, settings: Settings) -> ExtractedProject:
    """Validate the ZIP at `zip_path` and extract its source files into `dest` (must not exist)."""
    if not has_zip_magic(zip_path):
        raise UploadRejected(ErrorCode.UPLOAD_NOT_ZIP)
    try:
        with zipfile.ZipFile(zip_path) as archive:
            planned, ignored = _plan(archive, settings)
            return _extract(archive, planned, ignored, dest, settings)
    except UploadRejected:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, NotImplementedError,
            RuntimeError, ValueError, FileExistsError, NotADirectoryError, IsADirectoryError):
        # Truncated/corrupt data, CRC errors, encrypted or unsupported entries, duplicate names,
        # or a file and a directory with the same name.
        raise UploadRejected(ErrorCode.ZIP_CORRUPT) from None


def _plan(archive: zipfile.ZipFile, settings: Settings) -> tuple[list[tuple[zipfile.ZipInfo, str]], int]:
    """Check every entry using the central directory; return (files to extract, ignored count)."""
    infos = archive.infolist()
    if len(infos) > settings.max_zip_entries:
        raise UploadRejected(ErrorCode.ZIP_TOO_MANY_FILES)

    planned: list[tuple[zipfile.ZipInfo, str]] = []
    ignored = 0
    declared_total = 0
    for info in infos:
        name = safe_entry_name(info.filename)
        if is_symlink(info):
            raise UploadRejected(ErrorCode.ZIP_SYMLINK)
        if info.is_dir():
            continue
        if info.flag_bits & 0x1:
            raise UploadRejected(ErrorCode.ZIP_CORRUPT)  # encrypted entries are not supported
        if _ratio_too_high(info, settings.max_compression_ratio):
            raise UploadRejected(ErrorCode.ZIP_BOMB_SUSPECTED)
        declared_total += info.file_size
        if declared_total > settings.max_uncompressed_bytes:
            raise UploadRejected(ErrorCode.UPLOAD_TOO_LARGE)
        if PurePosixPath(name).suffix.lower() in ANALYZED_EXTENSIONS:
            planned.append((info, name))
        else:
            ignored += 1

    if not planned:
        raise UploadRejected(ErrorCode.NO_SUPPORTED_FILES)
    return planned, ignored


def _extract(
    archive: zipfile.ZipFile,
    planned: list[tuple[zipfile.ZipInfo, str]],
    ignored: int,
    dest: Path,
    settings: Settings,
) -> ExtractedProject:
    dest.mkdir(parents=True)
    root = dest.resolve()
    written_total = 0
    for info, name in planned:
        target = (root / name).resolve()
        if target == root or not target.is_relative_to(root):
            raise UploadRejected(ErrorCode.ZIP_PATH_TRAVERSAL)
        target.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with archive.open(info) as source, target.open("xb") as out:  # "x": never overwrite
            while chunk := source.read(CHUNK_SIZE):
                written += len(chunk)
                written_total += len(chunk)
                if written > info.file_size:  # header lied about the size
                    raise UploadRejected(ErrorCode.ZIP_BOMB_SUSPECTED)
                if written_total > settings.max_uncompressed_bytes:
                    raise UploadRejected(ErrorCode.UPLOAD_TOO_LARGE)
                out.write(chunk)
    return ExtractedProject(root, len(planned), ignored, written_total)
