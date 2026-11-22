"""Upload security tests (T4 size limits, T5 malicious uploads).

Two groups:
1. Generator checks (run now): each generated ZIP really has the property it is meant to test,
   so a passing upload test later means the defence works, not that the fixture was harmless.
2. API checks (xfail until Member A's upload module lands): every malicious ZIP is rejected
   with the stable error code from docs/contracts.md, the scan row is stored as 'rejected',
   a `scan.rejected` audit event is written, and no extracted files are left behind.
   `strict=True`: once the endpoint works these XPASS and fail, reminding us to remove the marker.
"""
from __future__ import annotations

import json
import stat
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from scripts.make_malicious_zips import (
    CASES,
    MAX_ENTRIES,
    MAX_RATIO,
    MAX_UNCOMPRESSED_BYTES,
    MAX_ZIP_BYTES,
    generate,
)
from backend.app.config import ANALYZED_EXTENSIONS, ZIP_MAGIC, load_settings

MALICIOUS = [key for key, case in CASES.items() if case.expected_code]


@pytest.fixture(scope="session")
def zips(tmp_path_factory) -> dict[str, Path]:
    return generate(tmp_path_factory.mktemp("malicious_zips"))


def entries(path: Path) -> list[zipfile.ZipInfo]:
    with zipfile.ZipFile(path) as zf:
        return zf.infolist()


# --- 1. the generated fixtures are what they claim to be -------------------------------------


def test_limits_match_server_defaults() -> None:
    settings = load_settings({})
    assert (MAX_ZIP_BYTES, MAX_UNCOMPRESSED_BYTES, MAX_ENTRIES, MAX_RATIO) == (
        settings.max_zip_bytes,
        settings.max_uncompressed_bytes,
        settings.max_zip_entries,
        settings.max_compression_ratio,
    )


def test_every_case_is_generated(zips) -> None:
    assert set(zips) == set(CASES)
    for path in zips.values():
        assert path.stat().st_size > 0


def test_zip_bomb_exceeds_ratio_but_not_total_size(zips) -> None:
    infos = entries(zips["zip_bomb"])
    worst = max(i.file_size / max(i.compress_size, 1) for i in infos)
    assert worst > MAX_RATIO
    assert sum(i.file_size for i in infos) <= MAX_UNCOMPRESSED_BYTES  # isolates the ratio check
    assert zips["zip_bomb"].stat().st_size < MAX_ZIP_BYTES


def test_uncompressed_too_large_stays_under_ratio_limit(zips) -> None:
    infos = entries(zips["uncompressed_too_large"])
    assert sum(i.file_size for i in infos) > MAX_UNCOMPRESSED_BYTES
    assert all(i.file_size / max(i.compress_size, 1) < MAX_RATIO for i in infos)
    assert zips["uncompressed_too_large"].stat().st_size < MAX_ZIP_BYTES


@pytest.mark.parametrize(
    ("key", "bad_name"),
    [("path_traversal", "../../evil.py"), ("absolute_path", "/tmp/evil.py"), ("drive_letter", "C:/Windows/evil.py")],
)
def test_unsafe_entry_names_are_kept_verbatim(zips, key, bad_name) -> None:
    assert bad_name in [i.filename for i in entries(zips[key])]


def test_symlink_entry_has_link_mode(zips) -> None:
    [link] = [i for i in entries(zips["symlink"]) if i.filename == "link.py"]
    assert link.create_system == 3
    assert stat.S_ISLNK(link.external_attr >> 16)


def test_too_many_files(zips) -> None:
    assert len(entries(zips["too_many_files"])) == 2500 > MAX_ENTRIES


def test_oversized_is_over_upload_limit(zips) -> None:
    assert zips["oversized"].stat().st_size > MAX_ZIP_BYTES


def test_renamed_txt_has_no_zip_magic(zips) -> None:
    assert not zips["renamed_txt"].read_bytes().startswith(ZIP_MAGIC)


def test_corrupt_has_magic_but_cannot_be_opened(zips) -> None:
    data = zips["corrupt"].read_bytes()
    assert data.startswith(ZIP_MAGIC)
    with pytest.raises(zipfile.BadZipFile):
        zipfile.ZipFile(BytesIO(data))


def test_no_supported_files(zips) -> None:
    names = [i.filename for i in entries(zips["no_supported_files"])]
    assert names and not any(Path(n).suffix in ANALYZED_EXTENSIONS for n in names)


def test_valid_control_is_a_normal_zip(zips) -> None:
    names = [i.filename for i in entries(zips["valid_control"])]
    assert names == ["app/main.py", "web/app.js"]


def test_generated_python_content_is_harmless(zips) -> None:
    banned = (b"import os", b"subprocess", b"eval(", b"exec(", b"open(", b"socket")
    for key, path in zips.items():
        if key in ("renamed_txt", "corrupt"):
            continue
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.filename.endswith(".py") and info.file_size < 1_000_000:
                    content = zf.read(info)
                    assert not any(b in content for b in banned), (key, info.filename)


# --- 2. the upload API rejects each one (pending Member A's upload module) ---------------------

PENDING = pytest.mark.xfail(
    reason="POST /api/scans returns 501 until Member A's upload module lands (Day 2)",
    strict=True,
)


def upload(client, path: Path):
    with path.open("rb") as handle:
        return client.post("/api/scans", files={"file": (path.name, handle, "application/zip")})


@PENDING
@pytest.mark.parametrize("key", MALICIOUS)
def test_malicious_upload_rejected_with_stable_code(client, db, settings, login_as, zips, key) -> None:
    case = CASES[key]
    login_as("analyst")

    response = upload(client, zips[key])

    assert response.status_code == case.expected_status
    assert response.json()["error"]["code"] == case.expected_code
    assert "Traceback" not in response.text

    scan = db.execute(
        "SELECT status, error_code FROM scans ORDER BY started_at DESC LIMIT 1"
    ).fetchone()
    assert tuple(scan) == ("rejected", case.expected_code)

    events = db.execute(
        "SELECT details_json FROM audit_events WHERE action = 'scan.rejected'"
    ).fetchall()
    assert len(events) == 1
    assert case.expected_code in json.loads(events[0]["details_json"]).values()

    leftovers = list(settings.upload_tmp_dir.rglob("*")) if settings.upload_tmp_dir.exists() else []
    assert leftovers == [], "extracted files must be deleted after a rejected upload"


@PENDING
def test_valid_control_upload_is_accepted(client, settings, login_as, zips) -> None:
    login_as("analyst")
    response = upload(client, zips["valid_control"])
    assert response.status_code == 201
    assert response.json()["status"] == "completed"
    leftovers = list(settings.upload_tmp_dir.rglob("*")) if settings.upload_tmp_dir.exists() else []
    assert leftovers == []


def test_viewer_cannot_upload_even_a_valid_zip(client, login_as, zips) -> None:
    # Already enforced today by require_role on the stub, so this one is not xfail.
    login_as("viewer")
    response = upload(client, zips["valid_control"])
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"


def test_upload_without_login_is_rejected(client, zips) -> None:
    assert upload(client, zips["valid_control"]).status_code == 401
