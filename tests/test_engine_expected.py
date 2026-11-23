"""Each vulnerable fixture's findings must equal fixtures/expected/<fixture file>.json.

The expected files pin rule_id, line, severity and confidence, so a change in scoring or
detection shows up as a diff in review. They must also agree with the `expect:` markers.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from backend.app.engine.runner import run_scan

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = ROOT / "fixtures" / "expected"
VULNERABLE = ROOT / "fixtures" / "vulnerable"
MARKER = re.compile(r"(?:#|//)\s*expect:\s*([A-Z]+\d{3}(?:\s*,\s*[A-Z]+\d{3})*)")
FIXTURES = sorted(p for p in VULNERABLE.rglob("*") if p.suffix in (".py", ".js"))


@pytest.fixture(scope="module")
def findings_by_file() -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for language_dir in sorted(p for p in VULNERABLE.iterdir() if p.is_dir()):
        for f in run_scan(language_dir, None).findings:
            grouped.setdefault(f.file_path, []).append(
                {"rule_id": f.rule_id, "line": f.line, "severity": f.severity, "confidence": f.confidence}
            )
    return grouped


def test_every_fixture_has_an_expected_file() -> None:
    assert {f"{p.name}.json" for p in FIXTURES} == {p.name for p in EXPECTED.glob("*.json")}


@pytest.mark.parametrize("fixture", FIXTURES, ids=lambda p: p.name)
def test_findings_match_expected_json(fixture: Path, findings_by_file) -> None:
    expected = json.loads((EXPECTED / f"{fixture.name}.json").read_text(encoding="utf-8"))
    assert expected["fixture"] == fixture.relative_to(ROOT).as_posix()
    actual = sorted(findings_by_file.get(fixture.name, []), key=lambda r: (r["line"], r["rule_id"]))
    assert actual == expected["findings"]


@pytest.mark.parametrize("fixture", FIXTURES, ids=lambda p: p.name)
def test_expected_json_agrees_with_markers(fixture: Path) -> None:
    markers = set()
    for number, text in enumerate(fixture.read_text(encoding="utf-8").splitlines(), start=1):
        match = MARKER.search(text)
        if match:
            markers |= {(number, rule.strip()) for rule in match.group(1).split(",")}
    expected = json.loads((EXPECTED / f"{fixture.name}.json").read_text(encoding="utf-8"))
    assert {(r["line"], r["rule_id"]) for r in expected["findings"]} == markers
