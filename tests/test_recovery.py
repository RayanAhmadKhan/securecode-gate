"""Startup recovery removes uploaded code that a crash left on disk, and nothing else.

Found while verifying the setup guide: killing the server mid-scan left the upload and all of
its extracted source files in tmp/uploads/scan-<hex>/ for good. The scan itself was already
marked failed at the next start (test_admin_api.py::test_startup_marks_interrupted_scans_failed).
"""
from __future__ import annotations

import os
import uuid

import pytest
from fastapi.testclient import TestClient

from backend.app.db.recovery import remove_leftover_uploads
from backend.app.main import create_app


def _leftover(root, name: str | None = None):
    folder = root / (name or f"scan-{uuid.uuid4().hex}")
    (folder / "src" / "app").mkdir(parents=True)
    (folder / "upload.zip").write_bytes(b"PK\x03\x04 not really")
    (folder / "src" / "app" / "secret_logic.py").write_text("API_KEY = 'x'\n", encoding="utf-8")
    return folder


def test_only_server_generated_upload_folders_are_removed(tmp_path) -> None:
    stale = [_leftover(tmp_path), _leftover(tmp_path)]
    keep = [
        _leftover(tmp_path, "scan-123"),  # wrong length
        _leftover(tmp_path, f"scan-{uuid.uuid4().hex.upper()}"),  # not what we generate
        _leftover(tmp_path, f"backup-{uuid.uuid4().hex}"),
    ]
    file_with_the_name = tmp_path / f"scan-{uuid.uuid4().hex}"
    file_with_the_name.write_text("a file, not a folder", encoding="utf-8")

    assert remove_leftover_uploads(tmp_path) == 2
    assert not any(folder.exists() for folder in stale)
    assert all(folder.exists() for folder in keep)
    assert file_with_the_name.exists()
    assert remove_leftover_uploads(tmp_path) == 0  # nothing left to do


def test_missing_folder_is_fine(tmp_path) -> None:
    assert remove_leftover_uploads(tmp_path / "does-not-exist") == 0


def test_symlinked_folder_is_not_followed(tmp_path) -> None:
    outside = tmp_path / "outside"
    (outside / "keep").mkdir(parents=True)
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    link = uploads / f"scan-{uuid.uuid4().hex}"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks is not permitted on this machine")
    remove_leftover_uploads(uploads)
    assert (outside / "keep").is_dir()


def test_server_start_removes_code_left_by_a_crash(settings) -> None:
    settings.upload_tmp_dir.mkdir(parents=True)
    stale = _leftover(settings.upload_tmp_dir)
    unrelated = settings.upload_tmp_dir / "README.txt"
    unrelated.write_text("not ours", encoding="utf-8")

    with TestClient(create_app(settings)) as client:
        assert client.get("/api/auth/me").status_code == 401  # the app is up
        assert not stale.exists()
        assert unrelated.exists()
