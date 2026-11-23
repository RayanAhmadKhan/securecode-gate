"""HTTP tests for POST/GET /api/scans and GET /api/scans/{id}/findings."""
from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import sqlite3
import zipfile
from pathlib import Path

import pytest

from backend.app.config import CSRF_HEADER_NAME
from backend.app.db.connection import connect, init_db
from backend.app.engine import ENGINE_VERSION

ROOT = Path(__file__).resolve().parents[1]
VULNERABLE = ROOT / "fixtures" / "vulnerable" / "python"
PY = b"def f(x):\n    return x\n"


def make_zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buffer.getvalue()


def vulnerable_project() -> bytes:
    # Pinned to the PY001-PY003 fixtures so new rule fixtures don't change these counts.
    entries = {f"app/{p.name}": p.read_bytes() for p in sorted(VULNERABLE.glob("py00[123]_*.py"))}
    entries["app/broken.py"] = b"def oops(:\n"
    entries["README.md"] = b"# demo\n"
    return make_zip(entries)


def upload(client, data: bytes, filename: str = "project.zip"):
    return client.post("/api/scans", files={"file": (filename, data, "application/zip")})


def audit(db: sqlite3.Connection, action: str) -> list[dict]:
    rows = db.execute("SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)).fetchall()
    return [dict(r) | {"details": json.loads(r["details_json"])} for r in rows]


def tmp_leftovers(settings) -> list[Path]:
    return list(settings.upload_tmp_dir.rglob("*")) if settings.upload_tmp_dir.exists() else []


# --- POST /api/scans: success path ----------------------------------------------------------------


def test_upload_scans_and_stores_findings(client, db, settings, login_as) -> None:
    login_as("analyst")
    data = vulnerable_project()

    response = upload(client, data, "shop.zip")

    assert response.status_code == 201, response.text
    scan = response.json()
    assert scan["status"] == "completed"
    assert scan["error_code"] is None
    assert scan["original_filename"] == "shop.zip"
    assert scan["sha256"] == hashlib.sha256(data).hexdigest()
    assert scan["size_bytes"] == len(data)
    assert scan["file_count"] == 4  # 3 fixtures + broken.py
    assert scan["files_ignored"] == 1  # README.md
    assert scan["skipped_files"] == [{"path": "app/broken.py", "reason": "syntax_error"}]
    assert scan["rule_config_version"] == 1
    assert scan["engine_version"] == ENGINE_VERSION
    assert scan["summary"] == {"critical": 5, "high": 13, "medium": 0, "low": 0, "suppressed": 0}
    assert scan["duration_ms"] >= 0 and scan["finished_at"]
    assert tmp_leftovers(settings) == []  # uploaded code is deleted

    assert db.execute("SELECT COUNT(*) FROM findings WHERE scan_id = ?", (scan["id"],)).fetchone()[0] == 18
    [submit] = audit(db, "scan.submit")
    [completed] = audit(db, "scan.completed")
    assert submit["target_id"] == completed["target_id"] == scan["id"]
    assert completed["details"]["findings"] == 18 and completed["details"]["skipped"] == 1


def test_default_rule_config_created_once(client, db, login_as) -> None:
    login_as("analyst")
    upload(client, make_zip({"a.py": PY}))
    upload(client, make_zip({"b.py": PY}))
    versions = db.execute("SELECT version, config_json FROM rule_configs").fetchall()
    assert len(versions) == 1
    config = json.loads(versions[0]["config_json"])
    assert config["rules"]["PY001"] == {"enabled": True, "severity": "critical"}
    assert len(audit(db, "config.change")) == 1


def test_scan_uses_current_rule_config(client, db, login_as) -> None:
    login_as("analyst")
    upload(client, make_zip({"a.py": PY}))  # creates version 1
    db.execute(
        "INSERT INTO rule_configs (version, config_json, changed_at, change_note) VALUES (2, ?, ?, ?)",
        (json.dumps({"min_confidence": "low", "rules": {"PY001": {"enabled": True, "severity": "low"}}}),
         "2026-11-23T00:00:00Z", "test"),
    )
    db.commit()
    scan = upload(client, make_zip({"a.py": b"eval(x)\n"})).json()
    assert scan["rule_config_version"] == 2
    assert scan["summary"]["low"] == 1


def test_filename_is_sanitised(client, login_as) -> None:
    login_as("analyst")
    # Control characters are covered in test_safe_zip.py; httpx percent-encodes them in transit.
    scan = upload(client, make_zip({"a.py": PY}), "..\\..\\evil.zip").json()
    assert scan["original_filename"] == "evil.zip"


# --- POST /api/scans: guards -------------------------------------------------------------------------


def test_auth_runs_before_the_body_is_read(client) -> None:
    huge = b"x" * (11 * 1024 * 1024)
    response = client.post("/api/scans", content=huge, headers={"Content-Type": "multipart/form-data; boundary=x"})
    assert response.status_code == 401  # not 413: nobody unauthenticated gets the server to read 11 MB


def test_missing_csrf_rejected_without_creating_a_scan(client, db, login_as) -> None:
    login_as("analyst")
    client.headers.pop(CSRF_HEADER_NAME)
    response = upload(client, make_zip({"a.py": PY}))
    assert response.json()["error"]["code"] == "CSRF_FAILED"
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


@pytest.mark.parametrize(
    "kwargs",
    [{"files": {"other": ("a.zip", b"PK", "application/zip")}}, {"data": {"file": "not a file"}}, {}],
    ids=["wrong-field", "text-field", "empty-body"],
)
def test_request_without_a_file_is_a_validation_error(client, db, login_as, kwargs) -> None:
    login_as("analyst")
    response = client.post("/api/scans", **kwargs)
    assert response.status_code in (400, 422)
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


def test_file_over_limit_rejected_while_copying(client, db, settings, login_as) -> None:
    client.app.state.settings = dataclasses.replace(settings, max_zip_bytes=1000)
    login_as("analyst")
    data = make_zip({f"f{i}.py": bytes(range(256)) * 4 for i in range(3)})  # > 1000 bytes, < limit+overhead
    response = upload(client, data, "big.zip")
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "UPLOAD_TOO_LARGE"
    row = db.execute("SELECT status, error_code, original_filename FROM scans").fetchone()
    assert tuple(row) == ("rejected", "UPLOAD_TOO_LARGE", "big.zip")


def test_chunked_upload_over_limit_is_cut_off_while_streaming(client, db, settings, login_as) -> None:
    client.app.state.settings = dataclasses.replace(settings, max_zip_bytes=10_000)
    login_as("analyst")
    boundary = "scgboundary"
    head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.zip\"\r\n"
            "Content-Type: application/zip\r\n\r\n").encode()

    def body():  # a generator: httpx sends it chunked, without Content-Length
        yield head
        for _ in range(200):
            yield b"\0" * 4096  # ~800 KB, far over 10 KB + overhead
        yield f"\r\n--{boundary}--\r\n".encode()

    response = client.post("/api/scans", content=body(),
                           headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "UPLOAD_TOO_LARGE"
    assert db.execute("SELECT status FROM scans").fetchone()[0] == "rejected"
    assert tmp_leftovers(settings) == []


def test_upload_rate_limit_per_user(client, db, settings, login_as) -> None:
    client.app.state.settings = dataclasses.replace(settings, scan_rate_limit_per_minute=2)
    login_as("analyst")
    data = make_zip({"a.py": PY})
    assert [upload(client, data).status_code for _ in range(2)] == [201, 201]
    limited = upload(client, data)
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "RATE_LIMITED"
    assert int(limited.headers["Retry-After"]) >= 1
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 2
    [event] = audit(db, "ratelimit.hit")
    assert event["details"] == {"scope": "scan_upload"}


def test_engine_failure_marks_scan_failed_without_leaking(client, db, settings, login_as, monkeypatch) -> None:
    def explode(*args, **kwargs):
        raise RuntimeError("secret internal detail /srv/app.py")

    monkeypatch.setattr("backend.app.api.scans.run_scan", explode)
    login_as("analyst")
    response = upload(client, make_zip({"a.py": PY}))
    assert response.status_code == 500
    assert response.json() == {"error": {"code": "INTERNAL_ERROR", "message": "The scan failed. Please try again later."}}
    assert "secret internal detail" not in response.text
    row = db.execute("SELECT status, error_code FROM scans").fetchone()
    assert tuple(row) == ("failed", "INTERNAL_ERROR")
    assert len(audit(db, "scan.failed")) == 1
    assert tmp_leftovers(settings) == []


# --- GET /api/scans and /api/scans/{id} ----------------------------------------------------------------


@pytest.fixture
def two_scans(client, login_as):
    login_as("analyst")
    first = upload(client, make_zip({"a.py": PY}), "Alpha-Service.zip").json()
    rejected = upload(client, b"not a zip", "beta.zip")
    assert rejected.status_code == 415
    return first


def test_list_scans_newest_first_with_filters(client, two_scans) -> None:
    items = client.get("/api/scans").json()["items"]
    assert [s["original_filename"] for s in items] == ["beta.zip", "Alpha-Service.zip"]
    assert items[0]["status"] == "rejected" and items[0]["error_code"] == "UPLOAD_NOT_ZIP"

    completed = client.get("/api/scans", params={"status": "completed"}).json()["items"]
    assert [s["id"] for s in completed] == [two_scans["id"]]
    by_name = client.get("/api/scans", params={"q": "alpha-serv"}).json()["items"]
    assert [s["original_filename"] for s in by_name] == ["Alpha-Service.zip"]
    assert client.get("/api/scans", params={"q": "%"}).json()["items"] == []  # no LIKE wildcards


@pytest.mark.parametrize("params", [{"status": "done"}, {"limit": 0}, {"limit": 501}, {"q": "x" * 101}])
def test_list_scans_rejects_bad_filters(client, login_as, params) -> None:
    login_as("viewer")
    response = client.get("/api/scans", params=params)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_viewer_can_read_scan_and_findings(client, two_scans, login_as) -> None:
    login_as("viewer", username="viewer2")
    scan = client.get(f"/api/scans/{two_scans['id']}").json()
    assert scan["id"] == two_scans["id"]
    assert client.get(f"/api/scans/{two_scans['id']}/findings").json() == {"items": []}


@pytest.mark.parametrize("path", [
    "/api/scans/00000000-0000-4000-8000-000000000000",
    "/api/scans/not-a-uuid",
    "/api/scans/00000000-0000-4000-8000-000000000000/findings",
    "/api/scans/not-a-uuid/findings",
])
def test_unknown_or_malformed_ids_get_generic_404(client, login_as, path) -> None:
    login_as("viewer")
    response = client.get(path)
    assert response.status_code == 404
    assert response.json() == {"error": {"code": "NOT_FOUND", "message": "Not found."}}


# --- GET /api/scans/{id}/findings ------------------------------------------------------------------------


@pytest.fixture
def vulnerable_scan(client, login_as):
    login_as("analyst")
    return upload(client, vulnerable_project()).json()


def test_findings_shape_and_order(client, vulnerable_scan) -> None:
    items = client.get(f"/api/scans/{vulnerable_scan['id']}/findings").json()["items"]
    assert len(items) == 18  # 5 PY001 + 6 PY002 + 7 PY003
    assert [f["severity"] for f in items[:5]] == ["critical"] * 5  # most severe first
    first = items[0]
    expected_keys = {
        "id", "scan_id", "rule_id", "rule_name", "rule_version", "language", "file_path", "line", "column",
        "end_line", "snippet", "severity", "confidence", "message", "recommendation", "cwe", "evidence",
        "fingerprint", "status", "suppression",
    }
    assert set(first) == expected_keys
    assert isinstance(first["evidence"], dict) and first["evidence"]["arg_kind"]
    assert first["status"] == "open" and first["suppression"] is None
    assert first["file_path"].startswith("app/")


@pytest.mark.parametrize(
    ("params", "count"),
    [({"severity": "critical"}, 5), ({"rule_id": "PY002"}, 6), ({"rule_id": "PY003", "severity": "high"}, 7),
     ({"status": "suppressed"}, 0), ({"severity": "low"}, 0)],
)
def test_findings_filters(client, vulnerable_scan, params, count) -> None:
    items = client.get(f"/api/scans/{vulnerable_scan['id']}/findings", params=params).json()["items"]
    assert len(items) == count


@pytest.mark.parametrize("params", [{"severity": "urgent"}, {"confidence": "sure"}, {"rule_id": "x' OR 1=1"},
                                    {"status": "closed"}])
def test_findings_rejects_bad_filters(client, vulnerable_scan, params) -> None:
    response = client.get(f"/api/scans/{vulnerable_scan['id']}/findings", params=params)
    assert response.status_code == 422


# --- schema upgrade for databases created before the new columns ----------------------------------------


def test_init_db_adds_new_scan_columns_to_old_databases(tmp_path) -> None:
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.execute(
        "CREATE TABLE scans (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, original_filename TEXT NOT NULL, "
        "sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL, file_count INTEGER NOT NULL DEFAULT 0, "
        "status TEXT NOT NULL, error_code TEXT, rule_config_version INTEGER, engine_version TEXT NOT NULL, "
        "started_at TEXT NOT NULL, finished_at TEXT, duration_ms INTEGER)"
    )
    old.commit()
    old.close()
    init_db(path)
    init_db(path)  # still idempotent
    conn = connect(path)
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
    conn.close()
    assert {"files_ignored", "skipped_json"} <= columns


# --- review findings on PR #6 -----------------------------------------------------------------------


def test_damaged_zip_is_rejected_and_audited(client, db, settings, login_as) -> None:
    login_as("analyst")
    data = make_zip({"a.py": PY, "b.py": PY})
    i = data.find(b"a.py")
    response = upload(client, data[:i] + data[i + 1:], "damaged.zip")
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "ZIP_CORRUPT"
    assert tuple(db.execute("SELECT status, error_code FROM scans").fetchone()) == ("rejected", "ZIP_CORRUPT")
    assert len(audit(db, "scan.rejected")) == 1
    assert tmp_leftovers(settings) == []


def test_unexpected_error_before_scanning_still_leaves_a_record(client, db, settings, login_as, monkeypatch) -> None:
    def disk_full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("backend.app.api.scans.validate_and_extract", disk_full)
    login_as("analyst")
    response = upload(client, make_zip({"a.py": PY}), "p.zip")
    assert response.status_code == 500
    assert response.json() == {"error": {"code": "INTERNAL_ERROR", "message": "The scan failed. Please try again later."}}
    assert "No space" not in response.text
    row = db.execute("SELECT status, error_code, original_filename FROM scans").fetchone()
    assert tuple(row) == ("failed", "INTERNAL_ERROR", "p.zip")
    assert [e["action"] for e in audit(db, "scan.submit") + audit(db, "scan.failed")] == ["scan.submit", "scan.failed"]
    assert tmp_leftovers(settings) == []


def test_malformed_multipart_is_a_client_error_not_a_failed_scan(client, db, login_as) -> None:
    login_as("analyst")
    response = client.post(
        "/api/scans", content=b"--x\r\nnot really multipart",
        headers={"Content-Type": "multipart/form-data; boundary=x"},
    )
    assert response.status_code in (400, 422)
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0
