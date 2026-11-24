"""FR-6: JSON and SARIF 2.1.0 reports, and GET /api/scans/{id}/report.

The SARIF checks are written out by hand (no jsonschema dependency): required keys from the
SARIF 2.1.0 spec plus the rules in CLAUDE.md (level mapping, 1-based columns, suppressions only
on suppressed results, run.properties).
"""
from __future__ import annotations

import io
import json
import re
import sqlite3
import zipfile
from typing import Any

import pytest

from backend.app.engine.rules import all_rules
from backend.app.reports.json_report import build_json_report
from backend.app.reports.sarif_report import artifact_uri, build_sarif_report, sarif_level

SECRET = "sk_live_9fQ2mX7pLr4TzW8vKc3N"
CODE_PY = (
    b"import os\n"
    b"def run(user):\n"
    b"    eval('x' + user)\n"
    b"    os.system('ls ' + user)\n"
    b"API_TOKEN = \"" + SECRET.encode() + b"\"\n"
)
CODE_JS = b"function show(el, req) {\n  el.innerHTML = req.query.name;\n}\n"
REASON = "Test-only helper that never receives user input."
LEVELS = {"error", "warning", "note", "none"}
SUPPRESSION_KINDS = {"inSource", "external"}


# --- helpers ------------------------------------------------------------------------------------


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


def audit(db: sqlite3.Connection, action: str) -> list[dict]:
    rows = db.execute("SELECT * FROM audit_events WHERE action = ? ORDER BY id", (action,)).fetchall()
    return [dict(r) | {"details": json.loads(r["details_json"])} for r in rows]


def assert_valid_sarif(log: dict[str, Any]) -> None:
    """Structural SARIF 2.1.0 checks (required properties and enums we rely on)."""
    assert log["version"] == "2.1.0"
    assert log["$schema"].endswith("sarif-2.1.0.json")
    assert isinstance(log["runs"], list) and len(log["runs"]) == 1
    run = log["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "SecureCode Gate"
    rule_ids = []
    for rule in driver["rules"]:
        assert re.fullmatch(r"[A-Z]{2,4}\d{3}", rule["id"])
        assert rule["name"] and rule["shortDescription"]["text"] and rule["help"]["text"]
        assert 0.0 < float(rule["properties"]["security-severity"]) <= 10.0
        assert rule["defaultConfiguration"]["level"] in LEVELS
        rule_ids.append(rule["id"])
    assert len(rule_ids) == len(set(rule_ids))
    assert {"rule_config_version", "engine_version"} <= run["properties"].keys()
    for result in run["results"]:
        assert result["ruleId"] in rule_ids
        assert driver["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in LEVELS
        assert result["message"]["text"]
        [location] = result["locations"]
        physical = location["physicalLocation"]
        uri = physical["artifactLocation"]["uri"]
        assert uri and not uri.startswith("/") and "\\" not in uri and ".." not in uri.split("/")
        region = physical["region"]
        assert region["startLine"] >= 1 and region["startColumn"] >= 1
        assert region["endLine"] >= region["startLine"]
        assert result["partialFingerprints"]
        for suppression in result.get("suppressions", []):
            assert suppression["kind"] in SUPPRESSION_KINDS
            assert suppression["justification"]


def finding(**overrides) -> dict[str, Any]:
    base = {
        "id": "f-1", "scan_id": "s-1", "rule_id": "PY001", "rule_name": "Use of eval/exec", "rule_version": "1.0",
        "language": "python", "file_path": "app/main.py", "line": 3, "column": 4, "end_line": 3,
        "snippet": "eval('x' + user)", "severity": "critical", "confidence": "high",
        "message": "eval() runs a concatenation.", "recommendation": "Don't.", "cwe": "CWE-95",
        "evidence": {"call": "eval", "arg_kind": "concatenation"}, "fingerprint": "a" * 64,
        "status": "open", "suppression": None,
    }
    return base | overrides


SCAN = {
    "id": "6f1c1d1e-0000-4000-8000-000000000001", "owner_id": "secret-owner-id", "original_filename": "p.zip",
    "sha256": "b" * 64, "size_bytes": 100, "file_count": 2, "files_ignored": 0, "status": "completed",
    "error_code": None, "rule_config_version": 3, "engine_version": "0.1.0",
    "started_at": "2026-11-24T10:00:00Z", "finished_at": "2026-11-24T10:00:01Z", "duration_ms": 1000,
}


# --- builders (pure) ------------------------------------------------------------------------------


@pytest.mark.parametrize(("severity", "level"),
                         [("critical", "error"), ("high", "error"), ("medium", "warning"), ("low", "note")])
def test_level_mapping(severity, level) -> None:
    assert sarif_level(severity) == level
    log = build_sarif_report(SCAN, [finding(severity=severity)])
    assert log["runs"][0]["results"][0]["level"] == level


def test_sarif_structure_and_run_properties() -> None:
    log = build_sarif_report(SCAN, [finding(), finding(id="f-2", rule_id="JS002", severity="high", line=9,
                                                       column=0, end_line=11, file_path="web/a b.js")])
    assert_valid_sarif(log)
    run = log["runs"][0]
    assert run["properties"]["rule_config_version"] == 3
    assert run["properties"]["engine_version"] == "0.1.0"
    assert run["tool"]["driver"]["version"] == "0.1.0"
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == [r.id for r in all_rules()]
    assert run["columnKind"] == "unicodeCodePoints"


def test_sarif_region_uses_finding_lines_and_one_based_column() -> None:
    result = build_sarif_report(SCAN, [finding(line=17, column=4, end_line=19)])["runs"][0]["results"][0]
    region = result["locations"][0]["physicalLocation"]["region"]
    assert (region["startLine"], region["startColumn"], region["endLine"]) == (17, 5, 19)
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/main.py"
    assert result["partialFingerprints"]["primaryLocationLineHash"] == "a" * 64


def test_sarif_suppressions_only_on_suppressed_results() -> None:
    suppressed = finding(id="f-2", status="suppressed",
                         suppression={"reason": REASON, "created_by": "alice", "created_at": "2026-11-24T10:05:00Z"})
    results = build_sarif_report(SCAN, [finding(), suppressed])["runs"][0]["results"]
    assert "suppressions" not in results[0]
    [entry] = results[1]["suppressions"]
    assert entry["kind"] == "external" and entry["justification"] == REASON
    assert entry["properties"] == {"suppressed_by": "alice", "suppressed_at": "2026-11-24T10:05:00Z"}


def test_rule_security_severity_follows_the_scans_config() -> None:
    rules = build_sarif_report(SCAN, [finding(severity="low")])["runs"][0]["tool"]["driver"]["rules"]
    py001 = next(r for r in rules if r["id"] == "PY001")
    assert py001["properties"]["severity"] == "low" and float(py001["properties"]["security-severity"]) < 4.0
    py002 = next(r for r in rules if r["id"] == "PY002")  # no findings: default severity (high)
    assert 7.0 <= float(py002["properties"]["security-severity"]) < 9.0


@pytest.mark.parametrize(("path", "uri"), [("app/main.py", "app/main.py"), ("a b/c%.js", "a%20b/c%25.js"),
                                           ("/abs.py", "abs.py"), ("win\\path.py", "win/path.py")])
def test_artifact_uri_is_relative_and_encoded(path, uri) -> None:
    assert artifact_uri(path) == uri


def test_reports_redact_snippets_again() -> None:
    leaked = finding(snippet=f'password = "{SECRET}"')
    sarif_text = json.dumps(build_sarif_report(SCAN, [leaked]))
    json_text = json.dumps(build_json_report(SCAN, [leaked], {}, generated_at="t"))
    assert SECRET not in sarif_text and SECRET not in json_text
    assert "[REDACTED]" in sarif_text and "[REDACTED]" in json_text


def test_json_report_shape_and_allow_list() -> None:
    report = build_json_report(SCAN, [finding()], {"critical": 1, "high": 0, "medium": 0, "low": 0, "suppressed": 0},
                               generated_at="2026-11-24T10:10:00Z", skipped_files=[{"path": "x.js", "reason": "syntax_error"}])
    assert report["report_version"] == "1.0"
    assert report["tool"] == {"name": "SecureCode Gate", "engine_version": "0.1.0"}
    assert report["rule_config_version"] == 3
    assert report["summary"]["critical"] == 1
    assert report["scan"]["skipped_files"] == [{"path": "x.js", "reason": "syntax_error"}]
    assert "owner_id" not in report["scan"]
    assert report["findings"][0]["evidence"] == {"call": "eval", "arg_kind": "concatenation"}
    assert "scan_id" not in report["findings"][0]


# --- API -------------------------------------------------------------------------------------------


@pytest.fixture
def scan(client, login_as):
    login_as("analyst")
    return upload(client, {"app/a.py": CODE_PY, "web/b.js": CODE_JS})


def get_report(client, scan_id: str, fmt: str):
    return client.get(f"/api/scans/{scan_id}/report", params={"format": fmt})


@pytest.mark.parametrize(("fmt", "media", "ext"), [("json", "application/json", "json"),
                                                   ("sarif", "application/sarif+json", "sarif")])
def test_export_is_a_download_and_audited(client, db, scan, fmt, media, ext) -> None:
    response = get_report(client, scan["id"], fmt)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith(media)
    assert response.headers["content-disposition"] == f'attachment; filename="securecode-gate-{scan["id"]}.{ext}"'
    assert response.headers["cache-control"] == "no-store"
    [event] = audit(db, "report.export")
    assert event["target_id"] == scan["id"] and event["actor_role"] == "analyst" and event["outcome"] == "success"
    assert event["details"]["format"] == fmt and event["details"]["findings"] >= 3


def test_default_format_is_json(client, scan) -> None:
    response = client.get(f"/api/scans/{scan['id']}/report")
    assert response.status_code == 200 and response.json()["report_version"] == "1.0"


def test_sarif_matches_stored_findings(client, scan) -> None:
    stored = client.get(f"/api/scans/{scan['id']}/findings").json()["items"]
    log = get_report(client, scan["id"], "sarif").json()
    assert_valid_sarif(log)
    results = log["runs"][0]["results"]
    assert len(results) == len(stored)
    by_fp = {r["partialFingerprints"]["primaryLocationLineHash"]: r for r in results}
    for item in stored:
        region = by_fp[item["fingerprint"]]["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] == item["line"] and region["startColumn"] == item["column"] + 1
        assert by_fp[item["fingerprint"]]["ruleId"] == item["rule_id"]
    assert log["runs"][0]["properties"]["rule_config_version"] == scan["rule_config_version"]


def test_reports_never_contain_the_hardcoded_secret(client, scan) -> None:
    for fmt in ("json", "sarif"):
        body = get_report(client, scan["id"], fmt).text
        assert SECRET not in body
    rules = {f["rule_id"] for f in get_report(client, scan["id"], "json").json()["findings"]}
    assert "GEN001" in rules  # the secret WAS found, only its value is hidden


def test_suppressed_finding_carries_justification(client, scan) -> None:
    target = client.get(f"/api/scans/{scan['id']}/findings").json()["items"][0]
    assert client.post(f"/api/findings/{target['id']}/suppress", json={"reason": REASON, "confirm": True}).status_code == 200

    json_report = get_report(client, scan["id"], "json").json()
    exported = next(f for f in json_report["findings"] if f["id"] == target["id"])
    assert exported["status"] == "suppressed" and exported["suppression"]["reason"] == REASON
    assert json_report["summary"]["suppressed"] == 1

    results = get_report(client, scan["id"], "sarif").json()["runs"][0]["results"]
    suppressed = [r for r in results if "suppressions" in r]
    assert len(suppressed) == 1
    assert suppressed[0]["partialFingerprints"]["primaryLocationLineHash"] == target["fingerprint"]
    assert suppressed[0]["suppressions"][0] == {
        "kind": "external", "status": "accepted", "justification": REASON,
        "properties": {"suppressed_by": "analyst", "suppressed_at": exported["suppression"]["created_at"]},
    }


def test_viewer_cannot_export_and_is_audited(client, db, scan, login_as) -> None:
    client.post("/api/auth/logout")
    login_as("viewer")
    response = get_report(client, scan["id"], "json")
    assert response.status_code == 403 and response.json()["error"]["code"] == "FORBIDDEN"
    assert audit(db, "report.export") == []
    assert any(e["actor_role"] == "viewer" for e in audit(db, "access.denied"))


def test_export_requires_login(client, scan) -> None:
    client.post("/api/auth/logout")
    assert get_report(client, scan["id"], "json").status_code == 401


@pytest.mark.parametrize("scan_id", ["6f1c1d1e-0000-4000-8000-000000000999", "not-a-uuid", "..%2F..%2Fetc"])
def test_unknown_or_malformed_scan_is_a_generic_404(client, login_as, scan_id) -> None:
    login_as("analyst")
    response = get_report(client, scan_id, "json")
    assert response.status_code == 404 and response.json()["error"]["code"] == "NOT_FOUND"


@pytest.mark.parametrize("fmt", ["xml", "SARIF", "", "json;sarif"])
def test_unknown_format_is_rejected(client, scan, fmt) -> None:
    response = get_report(client, scan["id"], fmt)
    assert response.status_code == 422 and response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_rejected_scan_has_no_report(client, db, login_as) -> None:
    login_as("analyst")
    response = client.post("/api/scans", files={"file": ("x.zip", b"not a zip at all", "application/zip")})
    assert response.json()["error"]["code"] == "UPLOAD_NOT_ZIP"
    scan_id = client.get("/api/scans").json()["items"][0]["id"]
    response = get_report(client, scan_id, "sarif")
    assert response.status_code == 422 and response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert audit(db, "report.export") == []
