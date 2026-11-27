"""T-final: robustness and portal security, end to end through the HTTP API.

Covers the final test round in docs/test-plan.md:
- TF.1  malformed JSON bodies on every JSON endpoint → stable 4xx, nothing echoed, no state change
- TF.14 oversized input (bodies, fields, query strings) → 4xx at the limit, accepted just under it
- TF.2  unauthenticated and wrong-role requests → generic denial that is identical for existing and
        unknown records, `access.denied` audited for logged-in users, no scan data in the response
- TF.8  the same ZIP submitted twice → two scans, same fingerprints, suppression carried over
- TF.9  an exception anywhere in the scan step → scan 'failed', INTERNAL_ERROR, no stack trace,
        no partial results, temp dir cleaned, the server keeps working
- TF.10 restart → data, sessions and audit log persist; stuck scans are failed exactly once
"""
from __future__ import annotations

import io
import json
import sqlite3
import uuid
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.auth import passwords
from backend.app.config import CSRF_HEADER_NAME
from backend.app.db import users_repo
from backend.app.db.connection import connect
from backend.app.db.timeutil import to_iso, utcnow
from backend.app.engine.rules import all_rules
from backend.app.main import create_app
from tests.conftest import TEST_PASSWORD

CANARY = "CANARY-7f3a"  # planted in bad input; must never come back in a response
CODE = b"def run(user):\n    eval('x' + user)\n    import os\n    os.system('ls ' + user)\n"
REASON = "Test-only helper that never receives user input."
GENERIC_500 = {"error": {"code": "INTERNAL_ERROR", "message": "The scan failed. Please try again later."}}
AUTH_REQUIRED = {"error": {"code": "AUTH_REQUIRED", "message": "Authentication required."}}
FORBIDDEN = {"error": {"code": "FORBIDDEN", "message": "You do not have permission to perform this action."}}


def make_zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buffer.getvalue()


def upload(client: TestClient, data: bytes, name: str = "shop.zip"):
    return client.post("/api/scans", files={"file": (name, data, "application/zip")})


def findings(client: TestClient, scan_id: str) -> list[dict]:
    response = client.get(f"/api/scans/{scan_id}/findings")
    assert response.status_code == 200, response.text
    return response.json()["items"]


def audit(db: sqlite3.Connection, action: str | None = None) -> list[dict]:
    sql, args = "SELECT * FROM audit_events ORDER BY id", ()
    if action:
        sql, args = "SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)
    return [dict(r) | {"details": json.loads(r["details_json"])} for r in db.execute(sql, args).fetchall()]


# Complete, fixed statements: table names can't be bound as parameters, and CLAUDE.md allows no
# SQL built with f-strings or concatenation, so each count has its own literal query.
COUNT_QUERIES = {
    "users": "SELECT COUNT(*) FROM users",
    "scans": "SELECT COUNT(*) FROM scans",
    "findings": "SELECT COUNT(*) FROM findings",
    "suppressions": "SELECT COUNT(*) FROM suppressions",
    "rule_configs": "SELECT COUNT(*) FROM rule_configs",
    "audit_events": "SELECT COUNT(*) FROM audit_events",
}


def count(db: sqlite3.Connection, table: str) -> int:
    return db.execute(COUNT_QUERIES[table]).fetchone()[0]


def assert_safe_error(response, status: int | tuple[int, ...], code: str) -> None:
    """A stable error body, no stack trace or exception text, nothing echoed back."""
    statuses = status if isinstance(status, tuple) else (status,)
    assert response.status_code in statuses, response.text
    body = response.json()
    assert set(body) == {"error"} and set(body["error"]) == {"code", "message"}
    assert body["error"]["code"] == code
    for leak in (CANARY, "Traceback", 'File "', "Error(", "sqlite3", "backend/app", "backend\\app"):
        assert leak not in response.text


def full_config(**overrides) -> dict:
    rules = {r.id: {"enabled": True, "severity": r.default_severity} for r in all_rules()}
    rules.update(overrides)
    return {"min_confidence": "low", "rules": rules}


@pytest.fixture
def analyst_scan(client, login_as) -> dict:
    """A completed scan uploaded by 'analyst', with its findings."""
    login_as("analyst")
    response = upload(client, make_zip({"app/run.py": CODE}))
    assert response.status_code == 201, response.text
    scan = response.json()
    scan["findings"] = findings(client, scan["id"])
    assert scan["findings"]
    return scan


# --- TF.1 malformed JSON bodies ----------------------------------------------------------------------

MALFORMED_BODIES = {
    "truncated": b'{"reason": "' + CANARY.encode(),
    "not_json": f"this is not json {CANARY}".encode(),
    "array": json.dumps([CANARY]).encode(),
    "null": b"null",
    "string": json.dumps(CANARY).encode(),
    "wrong_types": json.dumps({"reason": 12345, "confirm": "yes", "config": CANARY, "username": ["x"]}).encode(),
    "unknown_field": json.dumps({CANARY: True}).encode(),
    "invalid_utf8": b'{"reason": "\xff\xfe' + CANARY.encode() + b'"}',
    "deeply_nested": b"[" * 50_000 + b"]" * 50_000,
}
JSON_ENDPOINTS = {
    "login": ("POST", "/api/auth/login"),
    "suppress": ("POST", "/api/findings/{finding}/suppress"),
    "unsuppress": ("POST", "/api/findings/{finding}/unsuppress"),
    "rules": ("PUT", "/api/admin/rules"),
    "users": ("POST", "/api/admin/users"),
}


@pytest.mark.parametrize("endpoint", JSON_ENDPOINTS)
@pytest.mark.parametrize("body", MALFORMED_BODIES)
def test_malformed_json_is_rejected_without_side_effects(client, db, login_as, endpoint, body) -> None:
    login_as("admin")  # admin may call every endpoint, so only the body decides the outcome
    response = upload(client, make_zip({"a.py": CODE}))
    finding = findings(client, response.json()["id"])[0]["id"]
    before = {t: count(db, t) for t in ("users", "suppressions", "rule_configs")}

    method, path = JSON_ENDPOINTS[endpoint]
    response = client.request(method, path.format(finding=finding), content=MALFORMED_BODIES[body],
                              headers={"Content-Type": "application/json"})

    assert_safe_error(response, (400, 422), "VALIDATION_ERROR")
    assert {t: count(db, t) for t in before} == before


def test_wrong_content_type_and_empty_body_are_rejected(client, login_as) -> None:
    login_as("admin")
    login = json.dumps({"username": "admin", "password": TEST_PASSWORD}).encode()
    assert_safe_error(client.post("/api/auth/login", content=login, headers={"Content-Type": "text/plain"}),
                      422, "VALIDATION_ERROR")
    assert_safe_error(client.put("/api/admin/rules", content=b"", headers={"Content-Type": "application/json"}),
                      422, "VALIDATION_ERROR")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"json": {"file": CANARY}},
        {"content": b"--b\r\nbroken " + CANARY.encode(), "headers": {"Content-Type": "multipart/form-data; boundary=b"}},
        {"files": {"not_file": ("a.zip", b"PK\x03\x04", "application/zip")}},
    ],
    ids=["json_instead_of_multipart", "broken_multipart", "wrong_field_name"],
)
def test_malformed_upload_request_is_not_a_scan(client, db, settings, login_as, kwargs) -> None:
    login_as("analyst")
    assert_safe_error(client.post("/api/scans", **kwargs), (400, 422), "VALIDATION_ERROR")
    assert count(db, "scans") == 0
    assert not settings.upload_tmp_dir.exists() or list(settings.upload_tmp_dir.rglob("*")) == []


# --- TF.14 oversized input -------------------------------------------------------------------------------


def test_huge_login_body_is_rejected_and_not_echoed(client, db) -> None:
    response = client.post("/api/auth/login", json={"username": "admin", "password": CANARY + "x" * 3_000_000})
    assert_safe_error(response, 422, "VALIDATION_ERROR")
    assert len(response.content) < 500
    assert CANARY not in json.dumps([e["details"] for e in audit(db)])


def test_suppression_reason_length_boundary(client, db, analyst_scan) -> None:
    first, second = analyst_scan["findings"][:2]
    too_long = client.post(f"/api/findings/{first['id']}/suppress",
                           json={"reason": CANARY + "r" * (501 - len(CANARY)), "confirm": True})
    assert_safe_error(too_long, 422, "VALIDATION_ERROR")
    assert count(db, "suppressions") == 0

    at_limit = client.post(f"/api/findings/{second['id']}/suppress", json={"reason": "r" * 500, "confirm": True})
    assert at_limit.status_code == 200, at_limit.text
    assert count(db, "suppressions") == 1


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("PUT", "/api/admin/rules", {"config": full_config(), "change_note": CANARY + "n" * 500, "confirm": True}),
        ("PUT", "/api/admin/rules", {"config": {"rules": {f"X{i:03d}": {} for i in range(1000)}},
                                     "change_note": "big config", "confirm": True}),
        ("POST", "/api/admin/users", {"username": CANARY + "u" * 30, "password": "Str0ng-enough-pass!", "role": "viewer", "confirm": True}),
        ("POST", "/api/admin/users", {"username": "newuser", "password": CANARY + "p" * 200, "role": "viewer", "confirm": True}),
    ],
    ids=["change_note_501", "thousand_unknown_rules", "username_too_long", "password_too_long"],
)
def test_oversized_admin_input_is_rejected(client, db, login_as, method, path, body) -> None:
    login_as("admin")
    before = (count(db, "users"), count(db, "rule_configs"))
    assert_safe_error(client.request(method, path, json=body), 422, "VALIDATION_ERROR")
    assert (count(db, "users"), count(db, "rule_configs")) == before


@pytest.mark.parametrize(
    "url",
    [f"/api/scans?q={CANARY}{'q' * 100}", f"/api/admin/audit?action={CANARY}{'a' * 40}",
     f"/api/admin/audit?actor={CANARY}{'a' * 64}", "/api/admin/audit?limit=100000",
     f"/api/scans/{uuid.uuid4()}/findings?rule_id={CANARY}"],
    ids=["scan_search", "audit_action", "audit_actor", "audit_limit", "findings_rule_id"],
)
def test_oversized_query_strings_are_rejected(client, login_as, url) -> None:
    login_as("admin")
    assert_safe_error(client.get(url), 422, "VALIDATION_ERROR")


# --- TF.2 unauthenticated and wrong-role requests ---------------------------------------------------------


def protected_requests(scan_id: str, finding_id: str) -> list[tuple[str, str, dict | None]]:
    return [
        ("GET", "/api/scans", None),
        ("GET", f"/api/scans/{scan_id}", None),
        ("GET", f"/api/scans/{scan_id}/findings", None),
        ("GET", f"/api/scans/{scan_id}/report?format=sarif", None),
        ("POST", f"/api/findings/{finding_id}/suppress", {"reason": REASON, "confirm": True}),
        ("POST", f"/api/findings/{finding_id}/unsuppress", {"confirm": True}),
        ("GET", "/api/admin/audit", None),
        ("GET", "/api/admin/rules", None),
    ]


def test_unauthenticated_requests_get_the_same_generic_401(client, db, analyst_scan) -> None:
    secrets = (analyst_scan["original_filename"], analyst_scan["findings"][0]["snippet"], analyst_scan["id"])
    client.cookies.clear()
    client.headers.pop(CSRF_HEADER_NAME, None)
    before = count(db, "suppressions")
    real = protected_requests(analyst_scan["id"], analyst_scan["findings"][0]["id"])
    fake = protected_requests(str(uuid.uuid4()), str(uuid.uuid4()))
    for (method, path, body), (_, fake_path, _) in zip(real, fake, strict=True):
        response = client.request(method, path, json=body)
        assert response.status_code == 401 and response.json() == AUTH_REQUIRED, path
        assert client.request(method, fake_path, json=body).json() == response.json(), "existence leaked"
        assert not any(s in response.text for s in secrets)
    assert count(db, "suppressions") == before


@pytest.mark.parametrize(
    ("role", "method", "path", "body"),
    [
        ("viewer", "POST", "/api/findings/{finding}/suppress", {"reason": REASON, "confirm": True}),
        ("viewer", "GET", "/api/scans/{scan}/report?format=json", None),
        ("viewer", "POST", "/api/scans", None),
        ("viewer", "GET", "/api/admin/audit", None),
        ("analyst", "POST", "/api/findings/{finding}/unsuppress", {"confirm": True}),
        ("analyst", "PUT", "/api/admin/rules", {"config": full_config(), "change_note": "lower", "confirm": True}),
        ("analyst", "POST", "/api/admin/users",
         {"username": "sneaky", "password": "Str0ng-enough-pass!", "role": "admin", "confirm": True}),
    ],
)
def test_wrong_role_gets_generic_403_audited_and_nothing_changes(
    client, db, login_as, analyst_scan, role, method, path, body,
) -> None:
    login_as(role, username=f"{role}-2")
    before = {t: count(db, t) for t in ("users", "scans", "suppressions", "rule_configs")}
    denied_before = len(audit(db, "access.denied"))
    real = path.format(scan=analyst_scan["id"], finding=analyst_scan["findings"][0]["id"])
    fake = path.format(scan=uuid.uuid4(), finding=uuid.uuid4())

    response = client.request(method, real, json=body)
    assert response.status_code == 403 and response.json() == FORBIDDEN
    assert client.request(method, fake, json=body).json() == FORBIDDEN, "existence leaked"
    assert analyst_scan["findings"][0]["snippet"] not in response.text

    assert {t: count(db, t) for t in before} == before
    events = audit(db, "access.denied")[denied_before:]
    assert len(events) == 2
    for event in events:
        assert (event["actor_role"], event["outcome"], event["details"]["reason"]) == (role, "denied", "role")
        assert set(event["details"]) == {"reason", "method", "path"}  # no body, so no reason/password text


def test_reading_another_users_scan_is_allowed_but_unknown_ids_are_generic_404(client, analyst_scan, login_as) -> None:
    """Viewers may read every scan (contract); unknown and malformed ids look the same."""
    login_as("viewer")
    assert client.get(f"/api/scans/{analyst_scan['id']}").status_code == 200
    bodies = {json.dumps(client.get(f"/api/scans/{sid}").json()) for sid in (uuid.uuid4(), "not-a-uuid", "1' OR '1'='1")}
    assert bodies == {json.dumps({"error": {"code": "NOT_FOUND", "message": "Not found."}})}


# --- TF.8 repeated submission of the same ZIP ---------------------------------------------------------------


def test_same_zip_twice_gives_two_scans_same_fingerprints_and_carries_suppression(client, db, login_as) -> None:
    login_as("analyst")
    data = make_zip({"app/run.py": CODE, "app/other.py": b"def other(cmd):\n    exec(cmd)\n"})
    first = upload(client, data).json()
    first_findings = findings(client, first["id"])
    target = first_findings[0]
    assert client.post(f"/api/findings/{target['id']}/suppress", json={"reason": REASON, "confirm": True}).status_code == 200

    second = upload(client, data).json()
    second_findings = findings(client, second["id"])

    assert first["id"] != second["id"] and first["sha256"] == second["sha256"]
    assert sorted(f["fingerprint"] for f in first_findings) == sorted(f["fingerprint"] for f in second_findings)
    assert {f["id"] for f in first_findings}.isdisjoint(f["id"] for f in second_findings)
    by_fp = {f["fingerprint"]: f for f in second_findings}
    carried = by_fp[target["fingerprint"]]
    assert carried["status"] == "suppressed"
    assert carried["suppression"]["reason"] == REASON
    assert carried["suppression"]["created_by"] == "analyst"
    assert [f["status"] for f in second_findings].count("suppressed") == 1
    assert second["summary"]["suppressed"] == 1
    completed = audit(db, "scan.completed")
    assert [e["details"]["suppressed_by_earlier_decision"] for e in completed] == [0, 1]


# --- TF.9 safe failure --------------------------------------------------------------------------------------

FAILURE_POINTS = [
    pytest.param("backend.app.api.scans.run_scan", id="engine"),
    pytest.param("backend.app.db.findings_repo.insert_many", id="store_findings"),
    # fails after the findings were inserted: the transaction must roll them back
    pytest.param("backend.app.db.suppressions_repo.apply_to_scan", id="carry_suppressions"),
]


@pytest.mark.parametrize("target", FAILURE_POINTS)
def test_scan_failure_is_safe_and_the_server_recovers(client, db, settings, login_as, monkeypatch, target) -> None:
    def explode(*args, **kwargs):
        raise RuntimeError(f"{CANARY} internal detail C:\\srv\\backend\\app\\secret.py")

    monkeypatch.setattr(target, explode)
    login_as("analyst")
    response = upload(client, make_zip({"app/run.py": CODE}))

    assert response.status_code == 500 and response.json() == GENERIC_500
    assert_safe_error(response, 500, "INTERNAL_ERROR")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    [scan] = client.get("/api/scans").json()["items"]
    assert (scan["status"], scan["error_code"]) == ("failed", "INTERNAL_ERROR")
    assert findings(client, scan["id"]) == [], "a failed scan must not show partial results"
    assert count(db, "findings") == 0, "partial findings must be rolled back, not just hidden"
    assert_safe_error(client.get(f"/api/scans/{scan['id']}/report"), 422, "VALIDATION_ERROR")
    assert [e["action"] for e in audit(db) if e["action"].startswith("scan.")] == ["scan.submit", "scan.failed"]
    assert audit(db, "scan.failed")[0]["details"] == {"error_code": "INTERNAL_ERROR"}
    assert CANARY not in json.dumps([e["details"] for e in audit(db)])
    assert list(settings.upload_tmp_dir.rglob("*")) == []

    monkeypatch.undo()
    login_as("analyst", username="analyst-2")
    retry = upload(client, make_zip({"app/run.py": CODE}))
    assert retry.status_code == 201 and retry.json()["status"] == "completed"


# --- TF.10 recovery after restart ---------------------------------------------------------------------------


def login(client: TestClient, username: str) -> None:
    response = client.post("/api/auth/login", json={"username": username, "password": TEST_PASSWORD})
    assert response.status_code == 200, response.text
    client.headers[CSRF_HEADER_NAME] = response.json()["csrf_token"]


def snapshot(client: TestClient, scan_id: str) -> tuple[dict, list[dict]]:
    return client.get(f"/api/scans/{scan_id}").json(), findings(client, scan_id)


def test_restart_keeps_data_and_fails_stuck_scans_once(settings) -> None:
    stuck_id = "33333333-3333-4333-8333-333333333333"
    with TestClient(create_app(settings)) as first:
        conn = connect(settings.db_path)
        for role in ("analyst", "admin"):
            users_repo.create_user(conn, role, passwords.hash_password(TEST_PASSWORD), role)
        login(first, "admin")
        assert first.put("/api/admin/rules", json={
            "config": full_config(PY003={"enabled": True, "severity": "low"}),
            "change_note": "before restart", "confirm": True}).status_code == 200
        login(first, "analyst")
        scan_id = upload(first, make_zip({"app/run.py": CODE})).json()["id"]
        target = findings(first, scan_id)[0]
        assert first.post(f"/api/findings/{target['id']}/suppress", json={"reason": REASON, "confirm": True}).status_code == 200
        before = snapshot(first, scan_id)
        conn.execute(  # a scan the "crashed" server never finished
            "INSERT INTO scans (id, owner_id, original_filename, sha256, size_bytes, status, rule_config_version, "
            "engine_version, started_at) VALUES (?, ?, 'stuck.zip', 'abc', 10, 'queued', 2, '0.1.0', ?)",
            (stuck_id, users_repo.get_by_username(conn, "analyst").id, to_iso(utcnow())),
        )
        conn.commit()
        cookies = dict(first.cookies)
        csrf = first.headers[CSRF_HEADER_NAME]
        audit_before = audit(conn)
        conn.close()

    for _ in range(2):  # two restarts: recovery must not run twice for the same scan
        with TestClient(create_app(settings), cookies=cookies) as restarted:
            restarted.headers[CSRF_HEADER_NAME] = csrf
            assert restarted.get("/api/auth/me").json()["user"]["username"] == "analyst"  # session survived
            assert snapshot(restarted, scan_id) == before
            stuck = restarted.get(f"/api/scans/{stuck_id}").json()
            assert (stuck["status"], stuck["error_code"]) == ("failed", "INTERNAL_ERROR")

    conn = connect(settings.db_path)
    try:
        events = audit(conn)
        assert events[: len(audit_before)] == audit_before  # nothing rewritten
        failed = [e for e in events[len(audit_before):] if e["action"] == "scan.failed"]
        assert [(e["target_id"], e["details"]["reason"]) for e in failed] == [(stuck_id, "interrupted by a server restart")]
        assert conn.execute("SELECT MAX(version) FROM rule_configs").fetchone()[0] == 2
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM audit_events")
    finally:
        conn.close()

    with TestClient(create_app(settings)) as after:  # still fully usable, with the saved config
        login(after, "analyst")
        rescan = upload(after, make_zip({"app/run.py": CODE})).json()
        assert rescan["rule_config_version"] == 2
        assert rescan["summary"]["suppressed"] == 1


def test_database_file_is_the_only_state(settings, tmp_path: Path) -> None:
    """Nothing important lives in process memory: a fresh app on the same file sees everything."""
    with TestClient(create_app(settings)):
        conn = connect(settings.db_path)
        users_repo.create_user(conn, "analyst", passwords.hash_password(TEST_PASSWORD), "analyst")
        conn.close()
    with TestClient(create_app(settings)) as again:
        login(again, "analyst")
        assert again.get("/api/auth/me").json()["user"]["role"] == "analyst"
    assert settings.db_path.is_file() and settings.db_path.parent == tmp_path
