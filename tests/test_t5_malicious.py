"""T5: every malicious upload is rejected safely (FR-1).

For each ZIP from scripts/make_malicious_zips.py (generated in CI before pytest):
- the API returns the stable error code and HTTP status from docs/contracts.md, with no stack trace;
- the scan row is stored with status 'rejected' and that error_code, visible through the API;
- one `scan.submit` and one `scan.rejected` audit event are written, the latter with the code;
- nothing is left in the upload temp directory.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.make_malicious_zips import CASES

MALICIOUS = [key for key, case in CASES.items() if case.expected_code]


def upload(client, path: Path):
    with path.open("rb") as handle:
        return client.post("/api/scans", files={"file": (path.name, handle, "application/zip")})


def leftovers(settings) -> list[Path]:
    return list(settings.upload_tmp_dir.rglob("*")) if settings.upload_tmp_dir.exists() else []


def test_every_attack_case_is_covered() -> None:
    assert set(MALICIOUS) == {
        "zip_bomb", "uncompressed_too_large", "path_traversal", "absolute_path", "drive_letter",
        "symlink", "too_many_files", "oversized", "renamed_txt", "corrupt", "no_supported_files",
    }


@pytest.mark.parametrize("key", MALICIOUS)
def test_malicious_upload_rejected_with_stable_code(client, db, settings, login_as, malicious_zips, key) -> None:
    case = CASES[key]
    login_as("analyst")

    response = upload(client, malicious_zips[key])

    # 1. stable error, no internals
    assert response.status_code == case.expected_status
    assert response.json()["error"]["code"] == case.expected_code
    assert "Traceback" not in response.text and "File \"" not in response.text

    # 2. scan row stored as rejected, also visible through the API
    row = db.execute("SELECT id, status, error_code, rule_config_version FROM scans").fetchone()
    assert (row["status"], row["error_code"]) == ("rejected", case.expected_code)
    assert row["rule_config_version"] is None  # nothing was scanned
    scan = client.get(f"/api/scans/{row['id']}").json()
    assert (scan["status"], scan["error_code"]) == ("rejected", case.expected_code)
    assert client.get(f"/api/scans/{row['id']}/findings").json() == {"items": []}

    # 3. audit trail
    actions = [r["action"] for r in db.execute(
        "SELECT action FROM audit_events WHERE target_id = ? ORDER BY id", (row["id"],))]
    assert actions == ["scan.submit", "scan.rejected"]
    details = json.loads(db.execute(
        "SELECT details_json FROM audit_events WHERE action = 'scan.rejected'").fetchone()[0])
    assert details["error_code"] == case.expected_code

    # 4. no uploaded or extracted file left behind
    assert leftovers(settings) == [], "files must be deleted after a rejected upload"


def test_valid_control_upload_is_accepted(client, db, settings, login_as, malicious_zips) -> None:
    login_as("analyst")
    response = upload(client, malicious_zips["valid_control"])
    assert response.status_code == 201
    assert response.json()["status"] == "completed"
    assert response.json()["file_count"] == 2
    actions = [r["action"] for r in db.execute("SELECT action FROM audit_events WHERE action LIKE 'scan.%' ORDER BY id")]
    assert actions == ["scan.submit", "scan.completed"]
    assert leftovers(settings) == []


def test_rejections_do_not_block_later_valid_uploads(client, settings, login_as, malicious_zips) -> None:
    login_as("analyst")
    for key in ("zip_bomb", "path_traversal", "symlink"):
        assert upload(client, malicious_zips[key]).status_code == 400
    assert upload(client, malicious_zips["valid_control"]).status_code == 201
    assert leftovers(settings) == []
