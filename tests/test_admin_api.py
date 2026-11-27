"""Admin API: rule config versions, audit log, user creation, role denial, restart recovery."""
from __future__ import annotations

import io
import json
import sqlite3
import zipfile

import pytest
from fastapi.testclient import TestClient

from backend.app.db.timeutil import to_iso, utcnow
from backend.app.engine.rules import all_rules
from backend.app.main import create_app
from tests.conftest import TEST_PASSWORD

ADMIN_ROUTES = [
    ("get", "/api/admin/rules", None),
    ("put", "/api/admin/rules", {"config": {}, "change_note": "test", "confirm": True}),
    ("get", "/api/admin/audit", None),
    ("post", "/api/admin/users", {"username": "x", "password": "y", "role": "viewer", "confirm": True}),
]


def full_config(**overrides) -> dict:
    rules = {r.id: {"enabled": True, "severity": r.default_severity} for r in all_rules()}
    for rule_id, setting in overrides.items():
        rules[rule_id] = setting
    return {"min_confidence": "low", "rules": rules}


def put_rules(client, config: dict, note: str = "Lower PY005 for the demo", confirm=True):
    return client.put("/api/admin/rules", json={"config": config, "change_note": note, "confirm": confirm})


def audit(db: sqlite3.Connection, action: str) -> list[dict]:
    rows = db.execute("SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)).fetchall()
    return [dict(r) | {"details": json.loads(r["details_json"])} for r in rows]


# --- role checks -------------------------------------------------------------------------------------


@pytest.mark.parametrize("role", ["viewer", "analyst"])
@pytest.mark.parametrize(("method", "path", "body"), ADMIN_ROUTES)
def test_non_admins_are_denied_and_audited(client, db, login_as, role, method, path, body) -> None:
    login_as(role)
    response = client.request(method, path, json=body)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"
    [event] = audit(db, "access.denied")
    assert event["actor_role"] == role and event["details"]["reason"] == "role"
    assert db.execute("SELECT COUNT(*) FROM rule_configs").fetchone()[0] == 0  # nothing changed
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1


def test_admin_routes_require_login(client) -> None:
    for method, path, body in ADMIN_ROUTES:
        assert client.request(method, path, json=body).status_code == 401


# --- rule config ---------------------------------------------------------------------------------------


def test_get_rules_returns_the_current_version(client, login_as) -> None:
    login_as("admin")
    body = client.get("/api/admin/rules").json()
    assert body["version"] == 1
    assert body["config"]["min_confidence"] == "low"
    assert set(body["config"]["rules"]) == {r.id for r in all_rules()}
    assert body["change_note"] == "Default configuration" and body["changed_by"] is None


def test_put_creates_a_new_version_with_diff(client, db, login_as) -> None:
    login_as("admin")
    client.get("/api/admin/rules")  # version 1
    config = full_config(PY005={"enabled": True, "severity": "low"}, JS003={"enabled": False, "severity": "high"})
    config["min_confidence"] = "medium"

    response = put_rules(client, config)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["version"] == 2 and body["changed_by"] == "admin"
    assert body["change_note"] == "Lower PY005 for the demo"
    assert body["config"]["rules"]["PY005"] == {"enabled": True, "severity": "low"}
    versions = [r[0] for r in db.execute("SELECT version FROM rule_configs ORDER BY version")]
    assert versions == [1, 2]  # version 1 kept unchanged
    assert json.loads(db.execute("SELECT config_json FROM rule_configs WHERE version = 1").fetchone()[0])["rules"]["PY005"]["severity"] == "medium"

    event = audit(db, "config.change")[-1]
    assert event["target_id"] == "2" and event["actor_role"] == "admin"
    assert event["details"]["from_version"] == 1 and event["details"]["to_version"] == 2
    assert event["details"]["changes"] == {
        "min_confidence": ["low", "medium"],
        "PY005": {"severity": ["medium", "low"]},
        "JS003": {"enabled": [True, False]},
    }


def test_partial_put_is_a_full_replacement_and_is_normalised(client, db, login_as) -> None:
    login_as("admin")
    put_rules(client, {"rules": {"PY001": {"enabled": False}}})
    stored = json.loads(db.execute("SELECT config_json FROM rule_configs ORDER BY version DESC").fetchone()[0])
    assert set(stored["rules"]) == {r.id for r in all_rules()}  # every rule listed explicitly
    assert stored["rules"]["PY001"] == {"enabled": False, "severity": "critical"}
    assert stored["version"] == 2


@pytest.mark.parametrize(
    ("config", "note", "confirm"),
    [
        ({"rules": {"XX999": {"enabled": True}}}, "unknown rule", True),
        ({"rules": {"PY001": {"severity": "urgent"}}}, "bad severity", True),
        ({"rules": {"PY001": {"enable": False}}}, "typo key", True),
        ({"min_confidence": "sure"}, "bad confidence", True),
        (full_config(PY001={"enabled": False, "severity": "critical"}), "", True),
        (full_config(PY001={"enabled": False, "severity": "critical"}), "x" * 501, True),
        (full_config(PY001={"enabled": False, "severity": "critical"}), "valid note", False),
        (full_config(), "identical to the current one", True),
    ],
)
def test_invalid_rule_updates_are_rejected(client, db, login_as, config, note, confirm) -> None:
    login_as("admin")
    client.get("/api/admin/rules")
    response = put_rules(client, config, note=note, confirm=confirm)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert "urgent" not in response.text  # submitted values are not echoed
    assert db.execute("SELECT COUNT(*) FROM rule_configs").fetchone()[0] == 1
    assert audit(db, "config.change")[-1]["details"].get("source") == "default"


def test_config_change_applies_to_the_next_scan(client, db, login_as) -> None:
    """Config traceability: a new version is used by the next scan and recorded on it."""
    login_as("analyst", username="ana")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("a.py", "import hashlib\ndef f(data):\n    return hashlib.md5(data)\n")
    data = buffer.getvalue()

    def scan():
        response = client.post("/api/scans", files={"file": ("p.zip", data, "application/zip")})
        assert response.status_code == 201, response.text
        return response.json()

    first = scan()
    assert first["rule_config_version"] == 1 and first["summary"]["medium"] == 1

    login_as("admin")
    put_rules(client, full_config(PY005={"enabled": True, "severity": "low"}))
    login_as("analyst", username="ana2")
    second = scan()
    assert second["rule_config_version"] == 2
    assert second["summary"]["low"] == 1 and second["summary"]["medium"] == 0
    # the earlier scan still says which version produced it
    assert client.get(f"/api/scans/{first['id']}").json()["rule_config_version"] == 1


def test_rule_config_versions_stay_immutable(client, db, login_as) -> None:
    login_as("admin")
    client.get("/api/admin/rules")
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        db.execute("UPDATE rule_configs SET change_note = 'rewritten'")


# --- audit log ------------------------------------------------------------------------------------------


def test_audit_log_filters_and_paging(client, db, login_as) -> None:
    client.post("/api/auth/login", json={"username": "ghost", "password": "wrong-password-1"})
    login_as("analyst")
    login_as("admin")

    everything = client.get("/api/admin/audit").json()
    assert [e["id"] for e in everything["items"]] == sorted((e["id"] for e in everything["items"]), reverse=True)
    assert everything["next_before_id"] is None

    failures = client.get("/api/admin/audit", params={"action": "login.failure"}).json()["items"]
    assert [e["details"]["username"] for e in failures] == ["ghost"]

    by_name = client.get("/api/admin/audit", params={"actor": "analyst"}).json()["items"]
    assert by_name and all(e["actor_username"] == "analyst" for e in by_name)
    analyst_id = by_name[0]["actor_id"]
    by_id = client.get("/api/admin/audit", params={"actor": analyst_id}).json()["items"]
    assert [e["id"] for e in by_id] == [e["id"] for e in by_name]

    denied = client.get("/api/admin/audit", params={"outcome": "denied"}).json()["items"]
    assert all(e["outcome"] == "denied" for e in denied) and denied

    page = client.get("/api/admin/audit", params={"limit": 2}).json()
    assert len(page["items"]) == 2 and page["next_before_id"] == page["items"][-1]["id"]
    rest = client.get("/api/admin/audit", params={"limit": 2, "before_id": page["next_before_id"]}).json()
    assert all(e["id"] < page["next_before_id"] for e in rest["items"])


@pytest.mark.parametrize(
    "params", [{"action": "login.sucess"}, {"limit": 0}, {"limit": 501}, {"outcome": "maybe"}, {"before_id": 0}]
)
def test_audit_log_rejects_bad_filters(client, login_as, params) -> None:
    login_as("admin")
    response = client.get("/api/admin/audit", params=params)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_audit_log_never_contains_passwords(client, db, login_as) -> None:
    login_as("admin")
    client.post("/api/admin/users", json={"username": "newbie", "password": "a-long-unique-passphrase", "role": "viewer", "confirm": True})
    text = json.dumps(client.get("/api/admin/audit", params={"limit": 500}).json())
    assert "a-long-unique-passphrase" not in text and TEST_PASSWORD not in text


# --- users ------------------------------------------------------------------------------------------------


def test_admin_creates_a_user_who_can_log_in(client, db, login_as) -> None:
    login_as("admin")
    response = client.post("/api/admin/users", json={"username": "viewer2", "password": "a-long-unique-passphrase", "role": "viewer", "confirm": True})
    assert response.status_code == 201
    body = response.json()
    assert body["username"] == "viewer2" and body["role"] == "viewer" and body["id"] and body["created_at"]
    assert "password" not in json.dumps(body)

    [event] = audit(db, "user.create")
    assert event["details"] == {"username": "viewer2", "role": "viewer"}

    with TestClient(client.app) as other:
        login = other.post("/api/auth/login", json={"username": "viewer2", "password": "a-long-unique-passphrase"})
        assert login.status_code == 200 and login.json()["user"]["role"] == "viewer"


@pytest.mark.parametrize(
    ("body", "fragment"),
    [
        ({"username": "ADMIN", "password": "a-long-unique-passphrase", "role": "viewer", "confirm": True}, "already taken"),
        ({"username": "shorty", "password": "short", "role": "viewer", "confirm": True}, "at least 12"),
        ({"username": "longpw", "password": "x" * 80, "role": "viewer", "confirm": True}, "72 bytes"),
        ({"username": "no spaces", "password": "a-long-unique-passphrase", "role": "viewer", "confirm": True}, "username"),
        ({"username": "ab", "password": "a-long-unique-passphrase", "role": "viewer", "confirm": True}, "username"),
        ({"username": "root", "password": "a-long-unique-passphrase", "role": "superuser", "confirm": True}, "role"),
        ({"username": "extra", "password": "a-long-unique-passphrase", "role": "viewer", "is_admin": True, "confirm": True}, "unexpected field"),
    ],
)
def test_invalid_new_users_are_rejected(client, db, login_as, body, fragment) -> None:
    login_as("admin")
    response = client.post("/api/admin/users", json=body)
    assert response.status_code == 422
    assert fragment in response.json()["error"]["message"]
    assert body["password"] not in response.text
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1


# --- restart recovery ---------------------------------------------------------------------------------------


def test_startup_marks_interrupted_scans_failed(settings, client, db, create_user) -> None:
    owner = create_user("analyst")
    now = to_iso(utcnow())
    for scan_id, status in (("11111111-1111-4111-8111-111111111111", "queued"),
                            ("22222222-2222-4222-8222-222222222222", "completed")):
        db.execute(
            "INSERT INTO scans (id, owner_id, original_filename, sha256, size_bytes, status, engine_version, started_at) "
            "VALUES (?, ?, 'p.zip', 'abc', 10, ?, '0.1.0', ?)",
            (scan_id, owner.id, status, now),
        )
    db.commit()

    with TestClient(create_app(settings)):  # a "restart": the lifespan runs recovery
        pass

    rows = dict(db.execute("SELECT id, status FROM scans").fetchall())
    assert rows == {"11111111-1111-4111-8111-111111111111": "failed",
                    "22222222-2222-4222-8222-222222222222": "completed"}
    error, finished = db.execute(
        "SELECT error_code, finished_at FROM scans WHERE id = '11111111-1111-4111-8111-111111111111'").fetchone()
    assert error == "INTERNAL_ERROR" and finished
    [event] = audit(db, "scan.failed")
    assert event["target_id"] == "11111111-1111-4111-8111-111111111111"
    assert event["details"]["reason"] == "interrupted by a server restart"
