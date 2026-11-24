"""FR-5: suppress / unsuppress findings, carried over to re-scans by fingerprint."""
from __future__ import annotations

import io
import json
import sqlite3
import zipfile

import pytest

from backend.app.config import CSRF_HEADER_NAME

CODE_A = b"def run(user):\n    eval('x' + user)\n    import os\n    os.system('ls ' + user)\n"
CODE_B = b"def other(cmd):\n    exec(cmd)\n"
REASON = "Test-only helper that never receives user input."


def make_zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buffer.getvalue()


def upload(client, files: dict[str, bytes]) -> dict:
    response = client.post("/api/scans", files={"file": ("p.zip", make_zip(files), "application/zip")})
    assert response.status_code == 201, response.text
    return response.json()


def findings(client, scan_id: str) -> list[dict]:
    return client.get(f"/api/scans/{scan_id}/findings").json()["items"]


def audit(db: sqlite3.Connection, action: str) -> list[dict]:
    rows = db.execute("SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)).fetchall()
    return [dict(r) | {"details": json.loads(r["details_json"])} for r in rows]


@pytest.fixture
def scan(client, login_as):
    login_as("analyst")
    return upload(client, {"app/a.py": CODE_A, "app/b.py": CODE_B})


def suppress(client, finding_id: str, reason: str = REASON, confirm=True):
    return client.post(f"/api/findings/{finding_id}/suppress", json={"reason": reason, "confirm": confirm})


# --- suppress --------------------------------------------------------------------------------------


def test_analyst_suppresses_with_reason(client, db, scan) -> None:
    target = findings(client, scan["id"])[0]
    response = suppress(client, target["id"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "suppressed"
    assert body["suppression"]["reason"] == REASON
    assert body["suppression"]["created_by"] == "analyst"
    assert body["suppression"]["created_at"]

    summary = client.get(f"/api/scans/{scan['id']}").json()["summary"]
    assert summary["suppressed"] == 1
    assert client.get(f"/api/scans/{scan['id']}/findings", params={"status": "suppressed"}).json()["items"][0]["id"] == target["id"]

    [event] = audit(db, "finding.suppress")
    assert event["target_id"] == target["id"] and event["actor_role"] == "analyst"
    assert event["details"]["reason"] == REASON
    assert event["details"]["fingerprint"] == target["fingerprint"]


def test_reason_is_trimmed_before_length_check(client, scan) -> None:
    target = findings(client, scan["id"])[0]
    assert suppress(client, target["id"], reason="   short    ").status_code == 422
    response = suppress(client, target["id"], reason="   " + REASON + "   ")
    assert response.json()["suppression"]["reason"] == REASON


@pytest.mark.parametrize(
    "payload",
    [
        {"reason": "too short", "confirm": True},
        {"reason": "x" * 501, "confirm": True},
        {"reason": REASON, "confirm": False},
        {"reason": REASON},
        {"confirm": True},
        {"reason": REASON, "confirm": True, "extra": 1},
        {"reason": REASON + "\x00", "confirm": True},
        {"reason": REASON, "confirm": "yes"},
    ],
)
def test_invalid_suppress_requests(client, db, scan, payload) -> None:
    target = findings(client, scan["id"])[0]
    response = client.post(f"/api/findings/{target['id']}/suppress", json=payload)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert db.execute("SELECT COUNT(*) FROM suppressions").fetchone()[0] == 0


def test_cannot_suppress_twice(client, scan) -> None:
    target = findings(client, scan["id"])[0]
    assert suppress(client, target["id"]).status_code == 200
    again = suppress(client, target["id"])
    assert again.status_code == 422
    assert again.json()["error"]["message"] == "This finding is already suppressed."


@pytest.mark.parametrize("finding_id", ["00000000-0000-4000-8000-000000000000", "not-a-uuid"])
def test_unknown_finding_is_generic_404(client, scan, finding_id) -> None:
    response = suppress(client, finding_id)
    assert response.status_code == 404
    assert response.json() == {"error": {"code": "NOT_FOUND", "message": "Not found."}}


def test_viewer_cannot_suppress_and_is_audited(client, db, scan, login_as) -> None:
    target = findings(client, scan["id"])[0]
    login_as("viewer")
    response = suppress(client, target["id"])
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"
    assert audit(db, "access.denied")[-1]["actor_role"] == "viewer"
    assert db.execute("SELECT COUNT(*) FROM suppressions").fetchone()[0] == 0


def test_suppress_requires_csrf(client, scan) -> None:
    target = findings(client, scan["id"])[0]
    client.headers.pop(CSRF_HEADER_NAME)
    assert suppress(client, target["id"]).json()["error"]["code"] == "CSRF_FAILED"


# --- carry-over by fingerprint ---------------------------------------------------------------------------


def test_rescan_of_same_code_stays_suppressed_with_who_and_why(client, db, scan) -> None:
    target = findings(client, scan["id"])[0]
    suppress(client, target["id"])

    rescan = upload(client, {"app/a.py": CODE_A, "app/b.py": CODE_B})
    new_items = findings(client, rescan["id"])
    [carried] = [f for f in new_items if f["fingerprint"] == target["fingerprint"]]
    assert carried["id"] != target["id"]
    assert carried["status"] == "suppressed"
    assert carried["suppression"] == {"reason": REASON, "created_by": "analyst",
                                      "created_at": carried["suppression"]["created_at"]}
    assert rescan["summary"]["suppressed"] == 1
    assert all(f["status"] == "open" for f in new_items if f["fingerprint"] != target["fingerprint"])
    assert audit(db, "scan.completed")[-1]["details"]["suppressed_by_earlier_decision"] == 1


def test_changed_code_is_not_suppressed(client, scan) -> None:
    target = next(f for f in findings(client, scan["id"]) if f["rule_id"] == "PY001")
    suppress(client, target["id"])
    changed = upload(client, {"app/a.py": CODE_A.replace(b"'x' + user", b"'y' + user")})
    assert all(f["status"] == "open" for f in findings(client, changed["id"]))


def test_suppressing_covers_existing_scans_with_the_same_code(client, scan) -> None:
    second = upload(client, {"app/a.py": CODE_A})
    target = findings(client, scan["id"])[0]
    suppress(client, target["id"])
    [twin] = [f for f in findings(client, second["id"]) if f["fingerprint"] == target["fingerprint"]]
    assert twin["status"] == "suppressed"


# --- unsuppress ------------------------------------------------------------------------------------------


def test_analyst_cannot_unsuppress(client, scan) -> None:
    target = findings(client, scan["id"])[0]
    suppress(client, target["id"])
    response = client.post(f"/api/findings/{target['id']}/unsuppress", json={"confirm": True})
    assert response.status_code == 403


def test_admin_unsuppress_revokes_and_keeps_history(client, db, scan, login_as) -> None:
    target = findings(client, scan["id"])[0]
    suppress(client, target["id"])
    rescan = upload(client, {"app/a.py": CODE_A, "app/b.py": CODE_B})

    login_as("admin")
    assert client.post(f"/api/findings/{target['id']}/unsuppress", json={"confirm": False}).status_code == 422
    response = client.post(f"/api/findings/{target['id']}/unsuppress", json={"confirm": True})
    assert response.status_code == 200
    assert response.json()["status"] == "open" and response.json()["suppression"] is None
    for scan_id in (scan["id"], rescan["id"]):  # reopened everywhere
        assert all(f["status"] == "open" for f in findings(client, scan_id))

    [row] = db.execute("SELECT reason, revoked_by, revoked_at FROM suppressions").fetchall()
    assert row["reason"] == REASON and row["revoked_by"] and row["revoked_at"]  # kept, not deleted
    [event] = audit(db, "finding.unsuppress")
    assert event["actor_role"] == "admin"
    assert event["details"]["original_reason"] == REASON and event["details"]["suppressed_by"] == "analyst"

    again = client.post(f"/api/findings/{target['id']}/unsuppress", json={"confirm": True})
    assert again.status_code == 422 and again.json()["error"]["message"] == "This finding is not suppressed."


def test_can_suppress_again_after_revoke(client, db, scan, login_as) -> None:
    target = findings(client, scan["id"])[0]
    suppress(client, target["id"])
    login_as("admin")
    client.post(f"/api/findings/{target['id']}/unsuppress", json={"confirm": True})
    assert suppress(client, target["id"], reason="Re-reviewed: still a false positive.").status_code == 200
    assert db.execute("SELECT COUNT(*) FROM suppressions").fetchone()[0] == 2


# --- database-level guarantees ---------------------------------------------------------------------------


def test_suppressions_cannot_be_deleted_or_rewritten(client, db, scan) -> None:
    target = findings(client, scan["id"])[0]
    suppress(client, target["id"])
    with pytest.raises(sqlite3.IntegrityError, match="never deleted"):
        db.execute("DELETE FROM suppressions")
    with pytest.raises(sqlite3.IntegrityError, match="only be revoked"):
        db.execute("UPDATE suppressions SET reason = 'changed after the fact'")


def test_only_one_active_suppression_per_fingerprint(client, db, scan) -> None:
    target = findings(client, scan["id"])[0]
    suppress(client, target["id"])
    user_id = db.execute("SELECT id FROM users WHERE username = 'analyst'").fetchone()[0]
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "INSERT INTO suppressions (id, finding_id, fingerprint, reason, created_by, created_at) "
            "VALUES ('x', ?, ?, ?, ?, '2026-01-01T00:00:00Z')",
            (target["id"], target["fingerprint"], REASON, user_id),
        )
