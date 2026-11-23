"""Upload security fixtures and access checks.

1. Generator checks: each generated ZIP really has the property it is meant to test, so a
   passing upload test means the defence works, not that the fixture was harmless.
2. Access checks: only analysts/admins can upload.

The per-attack API checks (stable code, rejected row, audit, temp dir) are in test_t5_malicious.py.
"""
from __future__ import annotations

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
)
from backend.app.config import ANALYZED_EXTENSIONS, ZIP_MAGIC, load_settings

@pytest.fixture(scope="session")
def zips(malicious_zips) -> dict[str, Path]:
    return malicious_zips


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


# --- 2. access checks -----------------------------------------------------------------------


def upload(client, path: Path):
    with path.open("rb") as handle:
        return client.post("/api/scans", files={"file": (path.name, handle, "application/zip")})


def test_viewer_cannot_upload_even_a_valid_zip(client, login_as, zips) -> None:
    login_as("viewer")
    response = upload(client, zips["valid_control"])
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"


def test_upload_without_login_is_rejected(client, zips) -> None:
    assert upload(client, zips["valid_control"]).status_code == 401
