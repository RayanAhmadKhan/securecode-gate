"""T1: seeded vulnerabilities are detected end to end (FR-1 -> FR-4).

Each fixtures/vulnerable/<language>/ folder is zipped as a project, uploaded through
POST /api/scans as an analyst, and the findings returned by GET /api/scans/{id}/findings must equal
fixtures/expected/<file>.json for every file: same (file, line, rule_id), and also the same
severity and confidence.
"""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VULNERABLE = ROOT / "fixtures" / "vulnerable"
SAFE = ROOT / "fixtures" / "safe"
EXPECTED = ROOT / "fixtures" / "expected"
PROJECTS = sorted(p for p in VULNERABLE.iterdir() if p.is_dir())


def zip_folder(*folders: Path, prefix: bool = False) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for folder in folders:
            for file in sorted(folder.iterdir()):
                if file.suffix in (".py", ".js"):
                    zf.write(file, f"{folder.parent.name}/{folder.name}/{file.name}" if prefix else file.name)
    return buffer.getvalue()


def expected_for(files: list[Path], prefix: bool = False) -> set[tuple]:
    rows = set()
    for file in files:
        data = json.loads((EXPECTED / f"{file.name}.json").read_text(encoding="utf-8"))
        path = f"{file.parent.parent.name}/{file.parent.name}/{file.name}" if prefix else file.name
        rows |= {(path, r["line"], r["rule_id"], r["severity"], r["confidence"]) for r in data["findings"]}
    return rows


def upload_and_fetch(client, data: bytes, name: str) -> tuple[dict, set[tuple]]:
    response = client.post("/api/scans", files={"file": (name, data, "application/zip")})
    assert response.status_code == 201, response.text
    scan = response.json()
    items = client.get(f"/api/scans/{scan['id']}/findings").json()["items"]
    return scan, {(f["file_path"], f["line"], f["rule_id"], f["severity"], f["confidence"]) for f in items}


def test_there_are_projects_for_both_languages() -> None:
    assert [p.name for p in PROJECTS] == ["javascript", "python"]


@pytest.mark.parametrize("project", PROJECTS, ids=lambda p: p.name)
def test_seeded_project_findings_match_expected(client, login_as, project: Path) -> None:
    login_as("analyst")
    files = sorted(f for f in project.iterdir() if f.suffix in (".py", ".js"))

    scan, actual = upload_and_fetch(client, zip_folder(project), f"{project.name}-seeded.zip")

    expected = expected_for(files)
    assert actual == expected, {"missing": sorted(expected - actual), "extra": sorted(actual - expected)}
    assert scan["status"] == "completed"
    assert scan["file_count"] == len(files)
    assert scan["skipped_files"] == []
    assert sum(scan["summary"][s] for s in ("critical", "high", "medium", "low")) == len(expected)


def test_mixed_project_with_safe_code_reports_only_seeded_findings(client, login_as) -> None:
    """Vulnerable and safe folders of both languages in one ZIP: the safe files add nothing."""
    login_as("analyst")
    folders = [*PROJECTS, *sorted(p for p in SAFE.iterdir() if p.is_dir())]
    vulnerable_files = sorted(f for p in PROJECTS for f in p.iterdir() if f.suffix in (".py", ".js"))

    scan, actual = upload_and_fetch(client, zip_folder(*folders, prefix=True), "mixed.zip")

    assert actual == expected_for(vulnerable_files, prefix=True)
    assert {f["language"] for f in client.get(f"/api/scans/{scan['id']}/findings").json()["items"]} == {
        "python", "javascript",
    }


def test_rescanning_gives_identical_fingerprints(client, login_as) -> None:
    login_as("analyst")
    data = zip_folder(PROJECTS[0])
    first = client.post("/api/scans", files={"file": ("a.zip", data, "application/zip")}).json()
    second = client.post("/api/scans", files={"file": ("b.zip", data, "application/zip")}).json()

    def prints(scan_id):
        return sorted(f["fingerprint"] for f in client.get(f"/api/scans/{scan_id}/findings").json()["items"])

    assert first["id"] != second["id"]
    assert prints(first["id"]) == prints(second["id"])
