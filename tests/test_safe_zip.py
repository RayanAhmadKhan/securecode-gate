"""Unit tests for backend/app/upload/safe_zip.py (no HTTP)."""
from __future__ import annotations

import dataclasses
import io
import stat
import warnings
import zipfile
from pathlib import Path

import pytest

from backend.app.errors import ErrorCode
from backend.app.upload.receive import sanitize_filename
from backend.app.upload.safe_zip import UploadRejected, safe_entry_name, validate_and_extract

PY = b"def f(x):\n    return x\n"


def make_zip(tmp_path: Path, entries: list[tuple], name: str = "u.zip") -> Path:
    """entries: (name, data) or (ZipInfo, data)."""
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # duplicate-name warnings are part of some tests
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            for entry, data in entries:
                zf.writestr(entry, data)
    path = tmp_path / name
    path.write_bytes(buffer.getvalue())
    return path


def rejected_code(zip_path: Path, dest: Path, settings) -> ErrorCode:
    with pytest.raises(UploadRejected) as info:
        validate_and_extract(zip_path, dest, settings)
    return info.value.code


# --- entry names ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "clean"),
    [("src/app.py", "src/app.py"), ("./src//app.py", "src/app.py"), ("src\\win\\app.py", "src/win/app.py")],
)
def test_safe_names_are_normalised(raw, clean) -> None:
    assert safe_entry_name(raw) == clean


@pytest.mark.parametrize(
    "raw",
    [
        "../evil.py", "a/../../evil.py", "..\\..\\evil.py", "/etc/evil.py", "\\\\server\\share\\x.py",
        "C:/Windows/x.py", "c:x.py", "dir/file.py:stream", "a\x00b.py", "a\nb.py", "", "..", "./",
    ],
)
def test_unsafe_names_are_rejected(raw) -> None:
    with pytest.raises(UploadRejected) as info:
        safe_entry_name(raw)
    assert info.value.code == ErrorCode.ZIP_PATH_TRAVERSAL
    assert info.value.status == 400


# --- extraction -----------------------------------------------------------------------------------


def test_extracts_only_source_files_and_counts_the_rest(tmp_path, settings) -> None:
    zip_path = make_zip(tmp_path, [
        ("pkg/", b""),
        ("pkg/app.py", PY),
        ("web/app.mjs", b"export const x = 1;\n"),
        ("README.md", b"# hi\n"),
        ("logo.png", b"\x89PNG"),
    ])
    project = validate_and_extract(zip_path, tmp_path / "out", settings)
    files = sorted(p.relative_to(project.root).as_posix() for p in project.root.rglob("*") if p.is_file())
    assert files == ["pkg/app.py", "web/app.mjs"]
    assert (project.root / "pkg/app.py").read_bytes() == PY
    assert (project.file_count, project.files_ignored) == (2, 2)
    assert project.uncompressed_bytes == len(PY) + len(b"export const x = 1;\n")


@pytest.mark.parametrize(
    ("content", "code"),
    [(b"", ErrorCode.UPLOAD_NOT_ZIP), (b"hello world", ErrorCode.UPLOAD_NOT_ZIP),
     (b"PK\x03\x04garbage", ErrorCode.ZIP_CORRUPT)],
)
def test_not_a_zip_or_corrupt(tmp_path, settings, content, code) -> None:
    path = tmp_path / "x.zip"
    path.write_bytes(content)
    assert rejected_code(path, tmp_path / "out", settings) == code


def test_symlink_entry(tmp_path, settings) -> None:
    link = zipfile.ZipInfo("link.py")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    zip_path = make_zip(tmp_path, [("a.py", PY), (link, b"/etc/passwd")])
    assert rejected_code(zip_path, tmp_path / "out", settings) == ErrorCode.ZIP_SYMLINK


def test_encrypted_entry_is_rejected(tmp_path, settings) -> None:
    path = make_zip(tmp_path, [("a.py", PY)])
    data = bytearray(path.read_bytes())
    # Set the "encrypted" flag (bit 0 of general purpose flags) in the central directory record.
    central = data.rfind(b"PK\x01\x02")
    data[central + 8] |= 0x01
    path.write_bytes(bytes(data))
    assert rejected_code(path, tmp_path / "out", settings) == ErrorCode.ZIP_CORRUPT


@pytest.mark.parametrize(
    "entries",
    [[("a.py", PY), ("a.py", PY)], [("a.py", PY), ("a.py/b.py", PY)]],
    ids=["duplicate-name", "file-and-dir-same-name"],
)
def test_conflicting_names_are_corrupt(tmp_path, settings, entries) -> None:
    assert rejected_code(make_zip(tmp_path, entries), tmp_path / "out", settings) == ErrorCode.ZIP_CORRUPT


def test_entry_limit(tmp_path, settings) -> None:
    few = dataclasses.replace(settings, max_zip_entries=3)
    zip_path = make_zip(tmp_path, [(f"f{i}.py", PY) for i in range(4)])
    assert rejected_code(zip_path, tmp_path / "out", few) == ErrorCode.ZIP_TOO_MANY_FILES


def test_compression_ratio_limit(tmp_path, settings) -> None:
    strict = dataclasses.replace(settings, max_compression_ratio=5)
    zip_path = make_zip(tmp_path, [("a.py", b"#" + b" " * 10_000)])
    assert rejected_code(zip_path, tmp_path / "out", strict) == ErrorCode.ZIP_BOMB_SUSPECTED


def test_empty_files_are_fine(tmp_path, settings) -> None:
    project = validate_and_extract(make_zip(tmp_path, [("empty.py", b"")]), tmp_path / "out", settings)
    assert project.file_count == 1


def test_total_uncompressed_limit(tmp_path, settings) -> None:
    small = dataclasses.replace(settings, max_uncompressed_bytes=100)
    zip_path = make_zip(tmp_path, [("a.py", PY * 3), ("b.py", PY * 3)])
    assert rejected_code(zip_path, tmp_path / "out", small) == ErrorCode.UPLOAD_TOO_LARGE


@pytest.mark.parametrize(
    "entries",
    [[("docs/", b"")], [("README.md", b"x"), ("data.json", b"{}")]],
    ids=["only-dirs", "no-source"],
)
def test_no_supported_files(tmp_path, settings, entries) -> None:
    zip_path = make_zip(tmp_path, entries)
    assert rejected_code(zip_path, tmp_path / "out", settings) == ErrorCode.NO_SUPPORTED_FILES


def test_empty_zip_has_no_local_header_so_is_not_a_zip(tmp_path, settings) -> None:
    # A ZIP with no entries is only an end-of-central-directory record (PK\x05\x06).
    zip_path = make_zip(tmp_path, [])
    assert rejected_code(zip_path, tmp_path / "out", settings) == ErrorCode.UPLOAD_NOT_ZIP


def test_nothing_written_outside_destination(tmp_path, settings) -> None:
    zip_path = make_zip(tmp_path, [("ok.py", PY), ("../escape.py", PY)])
    rejected_code(zip_path, tmp_path / "out", settings)
    assert not (tmp_path / "escape.py").exists()
    assert not (tmp_path / "out").exists()  # names are checked before anything is extracted


# --- filename sanitising ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("project.zip", "project.zip"),
        ("../../evil.zip", "evil.zip"),
        ("C:\\Users\\me\\proj.zip", "proj.zip"),
        ("bad\x00\nname.zip", "badname.zip"),
        ("", "upload.zip"),
        (None, "upload.zip"),
    ],
)
def test_sanitize_filename(raw, clean) -> None:
    assert sanitize_filename(raw) == clean


def test_sanitize_filename_caps_length() -> None:
    assert len(sanitize_filename("a" * 500 + ".zip")) == 200


def shifted_zip(tmp_path: Path) -> Path:
    """A ZIP with one byte removed inside the first local header: every offset is now off by one.

    Reading the entry makes zipfile seek to a negative position (OSError) -- found in review.
    """
    path = make_zip(tmp_path, [("a.py", PY), ("b.py", PY)])
    data = path.read_bytes()
    i = data.find(b"a.py")
    path.write_bytes(data[:i] + data[i + 1:])
    return path


def test_damaged_local_header_is_corrupt_not_a_crash(tmp_path, settings) -> None:
    assert rejected_code(shifted_zip(tmp_path), tmp_path / "out", settings) == ErrorCode.ZIP_CORRUPT
