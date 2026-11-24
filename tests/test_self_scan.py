"""TF.11: SecureCode Gate scans its own source and finds nothing high or critical.

CLAUDE.md forbids eval, shell=True and pickle in our code; this test enforces it with our own
engine. It runs the strictest config (every rule enabled at its default severity, min_confidence
"low") over backend/ and frontend/, after proving on a vulnerable fixture that the same call
really detects things, so a broken scanner cannot make this test pass by finding nothing.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from backend.app.engine.rules import all_rules
from backend.app.engine.runner import run_scan

ROOT = Path(__file__).resolve().parents[1]
OWN_CODE = ["backend", "frontend"]
STRICTEST = {
    "min_confidence": "low",
    "rules": {r.id: {"enabled": True, "severity": r.default_severity} for r in all_rules()},
}


def describe(findings) -> list[str]:
    return [f"{f.severity} {f.rule_id} {f.file_path}:{f.line} {f.snippet}" for f in findings]


def test_the_same_scan_call_detects_seeded_vulnerabilities() -> None:
    result = run_scan(ROOT / "fixtures" / "vulnerable", STRICTEST)
    assert {f.rule_id for f in result.findings} == set(STRICTEST["rules"])
    assert any(f.severity in ("high", "critical") for f in result.findings)


@pytest.mark.parametrize("folder", OWN_CODE)
def test_own_code_has_no_high_or_critical_findings(folder: str) -> None:
    result = run_scan(ROOT / folder, STRICTEST)
    serious = [f for f in result.findings if f.severity in ("high", "critical")]
    assert serious == [], "\n".join(describe(serious))


@pytest.mark.parametrize("folder", OWN_CODE)
def test_own_code_is_fully_analysed(folder: str) -> None:
    """Every file was parsed; a skipped file would be a blind spot in the self-scan."""
    result = run_scan(ROOT / folder, STRICTEST)
    on_disk = [p for p in (ROOT / folder).rglob("*") if p.suffix in (".py", ".js", ".mjs", ".cjs")
               and "__pycache__" not in p.parts]
    assert result.skipped == []
    assert result.files_scanned == len(on_disk) > 0


def test_own_code_lower_severity_findings_are_known() -> None:
    """Medium/low findings are allowed but must be reviewed: today there are none, so any new
    one fails here and gets either fixed or listed (with a reason) in docs/test-plan.md TF.11."""
    reviewed: set[tuple[str, str]] = set()  # (rule_id, file_path) pairs accepted after review
    found = [f for folder in OWN_CODE for f in run_scan(ROOT / folder, STRICTEST).findings]
    assert [d for f, d in zip(found, describe(found), strict=True) if (f.rule_id, f.file_path) not in reviewed] == []
