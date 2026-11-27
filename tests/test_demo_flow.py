"""The demo in docs/demo-script.md, step by step through the real API.

Every number and result the script promises the audience is asserted here, so the demo can't
break silently before presentation day. ZIPs come from scripts/make_demo_zips.py, built in memory.
"""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.config import CSRF_HEADER_NAME
from tests.conftest import TEST_PASSWORD

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import make_demo_zips  # noqa: E402

DEMO_KEY = "pk9Fw2Lx7Qm4Rt8Vz1Nc6Hb3"  # the made-up key in fixtures/demo/shop-vulnerable/backend/payments.py
ZIPS = make_demo_zips.demo_zips()


def _signed_in(app, create_user, role: str) -> TestClient:
    create_user(role)
    client = TestClient(app)
    response = client.post("/api/auth/login", json={"username": role, "password": TEST_PASSWORD})
    client.headers[CSRF_HEADER_NAME] = response.json()["csrf_token"]
    return client


def _upload(client: TestClient, name: str):
    return client.post("/api/scans", files={"file": (name, ZIPS[name], "application/zip")})


def _findings(client: TestClient, scan_id: str) -> list[dict]:
    return client.get(f"/api/scans/{scan_id}/findings").json()["items"]


def _audit(db: sqlite3.Connection, action: str) -> list[dict]:
    rows = db.execute("SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)).fetchall()
    return [dict(row) | {"details": json.loads(row["details_json"] or "{}")} for row in rows]


def test_demo_zips_are_deterministic() -> None:
    assert make_demo_zips.demo_zips() == ZIPS
    assert set(ZIPS) == {"shop-fixed.zip", "shop.zip", "shop-malicious.zip"}


def test_the_whole_demo(app, client, db, create_user) -> None:
    analyst = _signed_in(app, create_user, "analyst")
    admin = _signed_in(app, create_user, "admin")
    viewer = _signed_in(app, create_user, "viewer")

    # 1. Safe sample: completed, nothing found.
    fixed = _upload(analyst, "shop-fixed.zip")
    assert fixed.status_code == 201
    fixed = fixed.json()
    assert (fixed["status"], fixed["file_count"]) == ("completed", 7)
    assert fixed["summary"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "suppressed": 0}

    # 2. Seeded vulnerable sample: 13 findings across all 11 rules.
    shop = _upload(analyst, "shop.zip").json()
    assert (shop["status"], shop["file_count"]) == ("completed", 7)
    assert shop["summary"] == {"critical": 2, "high": 8, "medium": 3, "low": 0, "suppressed": 0}
    findings = _findings(analyst, shop["id"])
    assert len(findings) == 13
    assert {f["rule_id"] for f in findings} == {
        "PY001", "PY002", "PY003", "PY004", "PY005", "PY006", "JS001", "JS002", "JS003", "JS004", "GEN001"}
    assert sorted(f["file_path"] + ":" + str(f["line"]) for f in findings if f["confidence"] == "low") == [
        "corner-shop/backend/maintenance.py:7", "corner-shop/frontend/static/search.js:18"]
    secret = next(f for f in findings if f["rule_id"] == "GEN001")
    assert secret["snippet"] == 'PAYMENT_API_KEY = "[REDACTED]"'

    # 3. Malicious variant: rejected before anything is extracted.
    bad = _upload(analyst, "shop-malicious.zip")
    assert bad.status_code == 400
    assert bad.json()["error"]["code"] == "ZIP_PATH_TRAVERSAL"

    # 4. History: newest first, all three visible to every role.
    history = viewer.get("/api/scans").json()["items"]
    assert [(s["original_filename"], s["status"]) for s in history] == [
        ("shop-malicious.zip", "rejected"), ("shop.zip", "completed"), ("shop-fixed.zip", "completed")]
    assert history[0]["error_code"] == "ZIP_PATH_TRAVERSAL"

    # 5. Suppress the MD5 cache-key finding, with a justification.
    cache = next(f for f in findings if f["file_path"] == "corner-shop/backend/cache.py")
    reason = "MD5 only names cache files; no security use"
    response = analyst.post(f"/api/findings/{cache['id']}/suppress", json={"reason": reason, "confirm": True})
    assert response.status_code == 200
    assert analyst.get(f"/api/scans/{shop['id']}").json()["summary"] == {
        "critical": 2, "high": 8, "medium": 2, "low": 0, "suppressed": 1}

    # 6. Export: the key never leaves the server; the suppression is in the SARIF.
    for fmt in ("json", "sarif"):
        report = analyst.get(f"/api/scans/{shop['id']}/report", params={"format": fmt})
        assert report.status_code == 200
        assert "attachment" in report.headers["content-disposition"]
        assert DEMO_KEY not in report.text and "[REDACTED]" in report.text
    sarif = analyst.get(f"/api/scans/{shop['id']}/report", params={"format": "sarif"}).json()
    suppressed = [r for r in sarif["runs"][0]["results"] if r.get("suppressions")]
    assert [r["suppressions"][0]["justification"] for r in suppressed] == [reason]

    # 7. Admin raises the minimum confidence to medium (a new rule version, 2).
    response = admin.put("/api/admin/rules", json={
        "config": {"min_confidence": "medium", "rules": {}},
        "change_note": "Demo: hide low-confidence findings", "confirm": True})
    assert response.status_code == 200 and response.json()["version"] == 2

    # 8. The admin rescans: the two low-confidence findings are gone, the suppression carried over.
    rescan = _upload(admin, "shop.zip").json()
    assert rescan["rule_config_version"] == 2 and rescan["sha256"] == shop["sha256"]
    assert rescan["summary"] == {"critical": 1, "high": 7, "medium": 2, "low": 0, "suppressed": 1}
    assert len(_findings(analyst, rescan["id"])) == 11
    assert analyst.get(f"/api/scans/{shop['id']}").json()["rule_config_version"] == 1  # earlier scan unchanged

    # 9. Traceability in the audit log.
    change = _audit(db, "config.change")[-1]
    assert change["actor_role"] == "admin"
    assert change["details"]["changes"] == {"min_confidence": ["low", "medium"]}
    assert change["details"]["change_note"] == "Demo: hide low-confidence findings"
    completed = _audit(db, "scan.completed")[-1]
    assert completed["target_id"] == rescan["id"]
    assert completed["details"]["rule_config_version"] == 2
    assert completed["details"]["suppressed_by_earlier_decision"] == 1
    assert _audit(db, "finding.suppress")[-1]["details"]["reason"] == reason
    assert _audit(db, "report.export")[-1]["actor_role"] == "analyst"
    assert _audit(db, "scan.rejected")[-1]["details"]["error_code"] == "ZIP_PATH_TRAVERSAL"

    # 10. The viewer is refused by the server, and it is logged.
    assert viewer.get("/api/admin/audit").status_code == 403
    assert _upload(viewer, "shop.zip").status_code == 403
    denied = [e for e in _audit(db, "access.denied") if e["actor_role"] == "viewer"]
    assert [(e["details"]["method"], e["details"]["path"]) for e in denied] == [
        ("GET", "/api/admin/audit"), ("POST", "/api/scans")]
    assert all(e["outcome"] == "denied" for e in denied)


@pytest.mark.parametrize("name", sorted(ZIPS))
def test_built_zip_files_match_the_script(tmp_path, name) -> None:
    assert make_demo_zips.main(["--out", str(tmp_path)]) == 0
    assert (tmp_path / name).read_bytes() == ZIPS[name]
