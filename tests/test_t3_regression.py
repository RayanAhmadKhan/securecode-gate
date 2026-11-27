"""T3.3: regression snapshots of the engine's full output for every fixture.

One scan of fixtures/ (vulnerable, safe and limitations; default rule config) is compared with:
- fixtures/expected/snapshots/<category>/<language>/<file>.json: every Finding field (column,
  end_line, redacted snippet, message, recommendation, cwe, evidence, fingerprint, ...). Safe
  fixtures are snapshotted too, as an empty list, so a new false positive shows up here.
- fixtures/expected/<file>.json: the hand-checked summary (rule_id, line, severity, confidence)
  for each vulnerable fixture, also read by test_engine_expected.py and test_t1_seeded.py.

Any change in detection, scoring, wording, snippet redaction or fingerprints fails this test,
so it has to be made on purpose. To accept a deliberate engine change, regenerate and review:

    python -m pytest tests/test_t3_regression.py --update-snapshots
    git diff fixtures/expected/

Regenerating cannot hide a missed vulnerability: test_engine_expected.py still checks the
summaries against the `expect:` markers written in the fixture source.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from backend.app.engine.runner import LANGUAGE_BY_EXTENSION, ScanResult, run_scan

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
EXPECTED = FIXTURES / "expected"
SNAPSHOTS = EXPECTED / "snapshots"
CATEGORIES = ("vulnerable", "safe", "limitations", "demo")  # demo: docs/demo-script.md depends on it
FIXTURE_FILES = sorted(
    path.relative_to(FIXTURES).as_posix()
    for category in CATEGORIES
    for path in (FIXTURES / category).rglob("*")
    if path.is_file() and path.suffix in LANGUAGE_BY_EXTENSION
)


def snapshot_path(rel: str) -> Path:
    return SNAPSHOTS / f"{rel}.json"


def summary_path(rel: str) -> Path:
    return EXPECTED / f"{Path(rel).name}.json"


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        pytest.fail(f"{path.relative_to(ROOT).as_posix()} is missing; run pytest with --update-snapshots")
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def scan() -> ScanResult:
    return run_scan(FIXTURES, None)


@pytest.fixture(scope="module")
def findings_by_file(scan: ScanResult) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for finding in scan.findings:
        grouped.setdefault(finding.file_path, []).append(finding.to_dict())
    for items in grouped.values():
        items.sort(key=lambda f: (f["line"], f["column"], f["rule_id"]))
    return grouped


def test_fixture_scan_is_complete(scan: ScanResult, findings_by_file) -> None:
    """Every fixture parses, and nothing outside the snapshotted folders produces findings."""
    assert scan.skipped == []
    assert scan.files_scanned == len(FIXTURE_FILES)
    assert set(findings_by_file) <= set(FIXTURE_FILES)


@pytest.mark.parametrize("rel", FIXTURE_FILES)
def test_engine_output_matches_snapshot(rel: str, findings_by_file, update_snapshots: bool) -> None:
    actual = {"fixture": f"fixtures/{rel}", "rule_config": "default", "findings": findings_by_file.get(rel, [])}
    if update_snapshots:
        write_json(snapshot_path(rel), actual)
        return
    assert actual == read_json(snapshot_path(rel))


@pytest.mark.parametrize("rel", [r for r in FIXTURE_FILES if r.startswith("vulnerable/")])
def test_engine_output_matches_expected_summary(rel: str, findings_by_file, update_snapshots: bool) -> None:
    actual = {
        "fixture": f"fixtures/{rel}",
        "findings": [
            {key: f[key] for key in ("rule_id", "line", "severity", "confidence")}
            for f in sorted(findings_by_file.get(rel, []), key=lambda f: (f["line"], f["rule_id"]))
        ],
    }
    if update_snapshots:
        write_json(summary_path(rel), actual)
        return
    assert actual == read_json(summary_path(rel))


def test_no_stale_snapshots(update_snapshots: bool) -> None:
    """A snapshot whose fixture was deleted or renamed would otherwise go unnoticed."""
    wanted = {snapshot_path(rel) for rel in FIXTURE_FILES}
    stale = sorted(p for p in SNAPSHOTS.rglob("*.json") if p not in wanted) if SNAPSHOTS.exists() else []
    if update_snapshots:
        for path in stale:
            path.unlink()
        return
    assert [p.relative_to(ROOT).as_posix() for p in stale] == []


def test_snapshots_record_only_redacted_snippets() -> None:
    """Snapshots are committed, so they must never hold a raw secret from the GEN001 fixtures."""
    for rel in FIXTURE_FILES:
        path = snapshot_path(rel)
        if not path.is_file():
            continue
        for finding in json.loads(path.read_text(encoding="utf-8"))["findings"]:
            if finding["rule_id"] == "GEN001":
                assert "REDACTED" in finding["snippet"], (rel, finding["line"])
