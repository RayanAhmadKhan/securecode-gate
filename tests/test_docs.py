"""Keep the security docs honest: every test they cite must exist, and the required content is there."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
CITING_DOCS = ["threat-model.md", "test-plan.md", "report.md"]
REFERENCE = re.compile(r"(tests/[\w/]+\.py)::(\w+)(?:\[[^\]]*\])?")


def test_functions(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


test_functions.__test__ = False  # helper, not a test


@pytest.mark.parametrize("doc", CITING_DOCS)
def test_every_cited_test_exists(doc: str) -> None:
    text = (DOCS / doc).read_text(encoding="utf-8")
    references = REFERENCE.findall(text)
    assert references, f"{doc} cites no tests"
    missing = []
    for file, name in references:
        path = ROOT / file
        if not path.is_file() or name not in test_functions(path):
            missing.append(f"{file}::{name}")
    assert not missing, f"{doc} cites tests that do not exist: {sorted(set(missing))}"


def test_threat_model_covers_required_threats() -> None:
    text = (DOCS / "threat-model.md").read_text(encoding="utf-8").lower()
    rows = re.findall(r"^\| tm-\d+ \|", text, flags=re.M)
    assert len(rows) >= 10
    for topic in (
        "zip slip", "zip bomb", "authentication bypass", "idor", "csrf", "brute force",
        "sql injection", "xss", "secret leakage", "audit log tampering", "huge upload", "session hijack",
    ):
        assert topic in text, topic
    for letter in ("spoofing", "tampering", "repudiation", "information disclosure", "denial of service", "elevation"):
        assert letter in text, letter


def test_dfd_has_mermaid_diagram_with_trust_boundaries() -> None:
    text = (DOCS / "dfd.md").read_text(encoding="utf-8")
    assert "```mermaid" in text
    for node in ("Browser", "Engine", "Temp storage", "Database", "FastAPI server"):
        assert node in text, node
    assert len(re.findall(r'subgraph TB\d', text)) == 4


def test_test_plan_has_all_sections_and_columns() -> None:
    text = (DOCS / "test-plan.md").read_text(encoding="utf-8")
    for section in ("## T1", "## T2", "## T3", "## T4", "## T5", "## T-final"):
        assert section in text, section
    headers = re.findall(
        r"^\| ID \| Input[^|]*\| Expected \| Actual \| Evidence \| Pass/Fail \|$", text, flags=re.M
    )
    assert len(headers) == 6
