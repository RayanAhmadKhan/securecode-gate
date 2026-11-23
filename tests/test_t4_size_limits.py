"""T4: upload size limits at their exact boundaries (FR-1).

- ZIP size: exactly 10 MB is accepted; 10 MB + 1 byte is rejected with 413 UPLOAD_TOO_LARGE.
- Total uncompressed size: exactly at the limit is accepted; one byte more is UPLOAD_TOO_LARGE.
- Entry count: exactly 2,000 entries is accepted; 2,001 is ZIP_TOO_MANY_FILES.
The ZIP-size and entry-count tests use the real default limits. The uncompressed-size test lowers
the limit so it can use incompressible (stored) data without uploading 50 MB.
"""
from __future__ import annotations

import dataclasses
import io
import random
import zipfile

import pytest

from backend.app.config import load_settings

DEFAULTS = load_settings({})
PY = b"x = 1\n"


def build_zip(entries: list[tuple[str, bytes]], compression=zipfile.ZIP_STORED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as zf:
        for name, data in entries:
            zf.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), data, compress_type=compression)
    return buffer.getvalue()


def zip_of_exact_size(total: int) -> bytes:
    """A valid ZIP (one .py file plus stored padding) whose size is exactly `total` bytes."""
    probe = build_zip([("app.py", PY), ("pad.bin", b"")])
    padding = total - len(probe)
    data = build_zip([("app.py", PY), ("pad.bin", bytes(padding))])
    assert len(data) == total
    return data


def upload(client, data: bytes, name: str = "limit.zip"):
    return client.post("/api/scans", files={"file": (name, data, "application/zip")})


def last_scan(db):
    return db.execute("SELECT status, error_code, size_bytes FROM scans ORDER BY rowid DESC LIMIT 1").fetchone()


# --- ZIP size (default 10 MB) -------------------------------------------------------------------


def test_zip_exactly_at_size_limit_is_accepted(client, db, login_as) -> None:
    login_as("analyst")
    data = zip_of_exact_size(DEFAULTS.max_zip_bytes)
    response = upload(client, data)
    assert response.status_code == 201, response.text
    assert response.json()["size_bytes"] == DEFAULTS.max_zip_bytes
    assert response.json()["files_ignored"] == 1  # the padding file


def test_zip_one_byte_over_size_limit_is_rejected(client, db, login_as) -> None:
    login_as("analyst")
    response = upload(client, zip_of_exact_size(DEFAULTS.max_zip_bytes + 1))
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "UPLOAD_TOO_LARGE"
    assert tuple(last_scan(db))[:2] == ("rejected", "UPLOAD_TOO_LARGE")


# --- total uncompressed size --------------------------------------------------------------------

LOW_UNCOMPRESSED = 8_192


@pytest.fixture
def low_uncompressed_limit(client, settings):
    client.app.state.settings = dataclasses.replace(settings, max_uncompressed_bytes=LOW_UNCOMPRESSED)


def incompressible(n: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(n)


@pytest.mark.parametrize(("extra", "accepted"), [(0, True), (1, False)], ids=["at-limit", "limit+1"])
def test_total_uncompressed_size_boundary(client, db, login_as, low_uncompressed_limit, extra, accepted) -> None:
    login_as("analyst")
    first = LOW_UNCOMPRESSED // 2
    entries = [("a.py", PY), ("data/one.bin", incompressible(first - len(PY), 1)),
               ("data/two.bin", incompressible(LOW_UNCOMPRESSED - first + extra, 2))]
    assert sum(len(d) for _, d in entries) == LOW_UNCOMPRESSED + extra
    response = upload(client, build_zip(entries))
    if accepted:
        assert response.status_code == 201, response.text
    else:
        assert response.status_code == 413
        assert response.json()["error"]["code"] == "UPLOAD_TOO_LARGE"
        assert tuple(last_scan(db))[:2] == ("rejected", "UPLOAD_TOO_LARGE")


# --- entry count (default 2,000) ----------------------------------------------------------------


@pytest.mark.parametrize(("count", "accepted"), [(DEFAULTS.max_zip_entries, True), (DEFAULTS.max_zip_entries + 1, False)],
                         ids=["2000-entries", "2001-entries"])
def test_entry_count_boundary(client, db, login_as, count, accepted) -> None:
    login_as("analyst")
    data = build_zip([(f"pkg/m{i:04d}.py", PY) for i in range(count)], zipfile.ZIP_DEFLATED)
    response = upload(client, data)
    if accepted:
        assert response.status_code == 201, response.text
        assert response.json()["file_count"] == count
    else:
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "ZIP_TOO_MANY_FILES"
        assert tuple(last_scan(db))[:2] == ("rejected", "ZIP_TOO_MANY_FILES")


def test_directory_entries_count_towards_the_entry_limit(client, login_as) -> None:
    """The limit is on ZIP entries, so 2,000 files plus one folder entry is too many."""
    login_as("analyst")
    entries = [("pkg/", b"")] + [(f"pkg/m{i:04d}.py", PY) for i in range(DEFAULTS.max_zip_entries)]
    assert upload(client, build_zip(entries, zipfile.ZIP_DEFLATED)).json()["error"]["code"] == "ZIP_TOO_MANY_FILES"
