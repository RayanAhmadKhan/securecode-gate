"""TF.12: rule config changes are traceable from the audit log to every scan and report.

One ZIP is scanned three times through the API while an admin changes JS002 (high → medium →
disabled). Each scan must record the version it used and report findings with that version's
severity; earlier scans and their SARIF reports must not change; each change is audited as
`config.change` with the diff and the admin's note. A control rule (PY003) never changes.
"""
from __future__ import annotations

import io
import json
import sqlite3
import zipfile

import pytest

from backend.app.engine.rules import all_rules

PROJECT = {
    "web/render.js": b"function show(el, location) {\n  el.innerHTML = location.hash;\n}\n",
    "app/run.py": b"import os\n\ndef run(name):\n    os.system('ls ' + name)\n",
}


def make_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in PROJECT.items():
            zf.writestr(name, data)
    return buffer.getvalue()


def config(**overrides) -> dict:
    rules = {r.id: {"enabled": True, "severity": r.default_severity} for r in all_rules()}
    rules.update(overrides)
    return {"min_confidence": "low", "rules": rules}


def audit(db: sqlite3.Connection, action: str) -> list[dict]:
    rows = db.execute("SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)).fetchall()
    return [dict(r) | {"details": json.loads(r["details_json"])} for r in rows]


@pytest.fixture
def trace(client, login_as):
    """Helpers that switch user like the real roles would."""

    class Trace:
        n = 0

        def as_role(self, role: str) -> None:
            self.n += 1
            login_as(role, username=f"{role}{self.n}")

        def scan(self) -> dict:
            self.as_role("analyst")
            response = client.post("/api/scans", files={"file": ("p.zip", make_zip(), "application/zip")})
            assert response.status_code == 201, response.text
            scan = response.json()
            items = client.get(f"/api/scans/{scan['id']}/findings").json()["items"]
            scan["by_rule"] = {f["rule_id"]: f for f in items}
            return scan

        def change(self, note: str, **overrides) -> dict:
            self.as_role("admin")
            response = client.put("/api/admin/rules", json={"config": config(**overrides), "change_note": note,
                                                            "confirm": True})
            assert response.status_code == 200, response.text
            return response.json()

        def sarif(self, scan_id: str) -> dict:
            response = client.get(f"/api/scans/{scan_id}/report?format=sarif")
            assert response.status_code == 200, response.text
            return response.json()

    return Trace()


def sarif_view(report: dict) -> dict:
    """rule_config_version plus, per result rule, its level and the rule's security-severity."""
    run = report["runs"][0]
    severity = {r["id"]: r["properties"]["security-severity"] for r in run["tool"]["driver"]["rules"]}
    return {
        "version": run["properties"]["rule_config_version"],
        "results": {r["ruleId"]: (r["level"], severity[r["ruleId"]]) for r in run["results"]},
    }


def test_severity_change_is_traceable_to_the_next_scan(client, db, trace) -> None:
    first = trace.scan()
    assert first["rule_config_version"] == 1
    assert {k: f["severity"] for k, f in first["by_rule"].items()} == {"JS002": "high", "PY003": "high"}

    saved = trace.change("JS002 noise on the demo app", JS002={"enabled": True, "severity": "medium"})
    assert saved["version"] == 2

    second = trace.scan()
    assert second["rule_config_version"] == 2
    assert second["by_rule"]["JS002"]["severity"] == "medium"
    assert second["by_rule"]["PY003"]["severity"] == "high"  # control rule untouched
    assert second["by_rule"]["JS002"]["fingerprint"] == first["by_rule"]["JS002"]["fingerprint"]
    assert second["summary"]["high"] == 1 and second["summary"]["medium"] == 1

    # audit: who changed what, why, and which version the next scan used
    created, change = audit(db, "config.change")
    # version 1 is created from the engine defaults by the first scan, as a system event
    assert (created["actor_id"], created["target_id"], created["details"]) == (None, "1", {"version": 1, "source": "default"})
    assert (change["actor_role"], change["target_type"], change["target_id"]) == ("admin", "rule_config", "2")
    assert change["details"]["from_version"] == 1 and change["details"]["to_version"] == 2
    assert change["details"]["changes"] == {"JS002": {"severity": ["high", "medium"]}}
    assert change["details"]["change_note"] == "JS002 noise on the demo app"
    completed = {e["target_id"]: e["details"]["rule_config_version"] for e in audit(db, "scan.completed")}
    assert completed == {first["id"]: 1, second["id"]: 2}

    # the earlier scan and its report still describe version 1
    trace.as_role("analyst")
    assert client.get(f"/api/scans/{first['id']}").json()["rule_config_version"] == 1
    again = {f["rule_id"]: f["severity"] for f in client.get(f"/api/scans/{first['id']}/findings").json()["items"]}
    assert again == {"JS002": "high", "PY003": "high"}
    assert sarif_view(trace.sarif(first["id"])) == {
        "version": 1, "results": {"JS002": ("error", "8.0"), "PY003": ("error", "8.0")}}
    assert sarif_view(trace.sarif(second["id"])) == {
        "version": 2, "results": {"JS002": ("warning", "5.5"), "PY003": ("error", "8.0")}}


def test_disabling_a_rule_is_traceable_too(client, db, trace) -> None:
    trace.change("JS002 noise on the demo app", JS002={"enabled": True, "severity": "medium"})
    trace.change("JS002 handled by the framework's escaping", JS002={"enabled": False, "severity": "medium"})

    third = trace.scan()
    assert third["rule_config_version"] == 3
    assert set(third["by_rule"]) == {"PY003"}
    assert sarif_view(trace.sarif(third["id"]))["version"] == 3

    changes = [(e["details"].get("to_version", 1), e["details"].get("changes")) for e in audit(db, "config.change")]
    assert changes == [
        (1, None),
        (2, {"JS002": {"severity": ["high", "medium"]}}),
        (3, {"JS002": {"enabled": [True, False]}}),
    ]
    stored = {v: json.loads(c)["rules"]["JS002"] for v, c in db.execute("SELECT version, config_json FROM rule_configs")}
    assert stored == {1: {"enabled": True, "severity": "high"},
                      2: {"enabled": True, "severity": "medium"},
                      3: {"enabled": False, "severity": "medium"}}


def test_a_scan_always_uses_the_version_current_when_it_started(client, trace) -> None:
    versions = [trace.scan()["rule_config_version"]]
    for severity in ("medium", "low", "critical"):
        trace.change(f"try {severity}", JS002={"enabled": True, "severity": severity})
        scan = trace.scan()
        versions.append(scan["rule_config_version"])
        assert scan["by_rule"]["JS002"]["severity"] == severity
    assert versions == [1, 2, 3, 4]
