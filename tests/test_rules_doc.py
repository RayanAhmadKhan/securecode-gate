"""docs/rules.md stays true: every example in it is scanned with the real engine.

Code blocks are tagged after the language: ```python flagged, ```javascript not-flagged, etc.
- flagged / false-positive: exactly the lines marked `# flagged: RULE (confidence)` (or `//`) are
  reported, with that rule and confidence, and nothing else;
- not-flagged / missed: nothing is reported.
Every block must parse, so a typo can't make a "not flagged" example pass by being skipped.
The rule table must match the registry, and every known miss / false alarm in
fixtures/limitations/ must appear on the page.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from backend.app.engine.rules import all_rules
from backend.app.engine.runner import run_scan

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
KINDS = ("flagged", "not-flagged", "missed", "false-positive")
EXTENSION = {"python": ".py", "javascript": ".js"}
MARKER = re.compile(r"(?:#|//)\s*flagged:\s*([A-Z]+\d{3})\s*\((high|medium|low)\)")


def _blocks() -> list[tuple[str, str, str, str]]:
    """(section heading, language, kind, code) for every tagged block, in page order."""
    blocks, section, current = [], "", None
    for line in DOC.split("\n"):
        if current is not None:
            if line.startswith("```"):
                blocks.append((section, *current[:2], "\n".join(current[2])))
                current = None
            else:
                current[2].append(line)
        elif line.startswith("## "):
            section = line[3:].split(" ")[0]
        elif line.startswith("```"):
            parts = line[3:].split()
            if len(parts) == 2 and parts[0] in EXTENSION and parts[1] in KINDS:
                current = (parts[0], parts[1], [])
    return blocks


BLOCKS = _blocks()


@pytest.mark.parametrize(
    ("section", "language", "kind", "code"),
    BLOCKS,
    ids=[f"{s}-{k}-{i}" for i, (s, _, k, _) in enumerate(BLOCKS)],
)
def test_example_matches_the_engine(tmp_path, section, language, kind, code) -> None:
    (tmp_path / f"example{EXTENSION[language]}").write_text(code + "\n", encoding="utf-8")
    result = run_scan(tmp_path)
    assert result.skipped == [] and result.files_scanned == 1, "the example must parse"
    found = sorted((f.line, f.rule_id, f.confidence) for f in result.findings)
    expected = sorted(
        (number, m.group(1), m.group(2))
        for number, line in enumerate(code.split("\n"), start=1)
        for m in [MARKER.search(line)] if m
    )
    if kind in ("flagged", "false-positive"):
        assert expected, "a flagged block needs at least one `flagged:` marker"
        assert found == expected
    else:
        assert not expected, "unflagged blocks must not carry `flagged:` markers"
        assert found == []


def test_every_rule_has_flagged_and_unflagged_examples() -> None:
    by_rule: dict[str, set[str]] = {}
    for section, _, kind, _ in BLOCKS:
        by_rule.setdefault(section, set()).add(kind)
    for rule in all_rules():
        assert {"flagged", "not-flagged"} <= by_rule.get(rule.id, set()), rule.id


def test_rule_table_matches_the_registry() -> None:
    rows = re.findall(r"^\| \[([A-Z]+\d{3})\]\(#[^)]+\) \| (.+?) \| (.+?) \| (\w+) \| \[(CWE-\d+)\]", DOC, re.M)
    table = {rule_id: (name, severity, cwe) for rule_id, name, _lang, severity, cwe in rows}
    assert table == {r.id: (r.name, r.default_severity, r.cwe) for r in all_rules()}


def test_every_rule_has_a_section_the_table_links_to() -> None:
    for rule in all_rules():
        assert re.search(rf"^## {rule.id} — ", DOC, re.M), rule.id


def test_limitations_page_quotes_the_current_evaluation() -> None:
    """The accuracy table in limitations-and-ethics.md equals the Overall rows of evaluation.md."""
    evaluation = (ROOT / "docs" / "evaluation.md").read_text(encoding="utf-8")
    page = (ROOT / "docs" / "limitations-and-ethics.md").read_text(encoding="utf-8")
    overall = re.findall(r"^\| \*\*Overall\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \| "
                         r"\*\*([\d.]+)\*\* \| \*\*([\d.]+)\*\* \|", evaluation, re.M)
    quoted = re.findall(r"^\| (?:Core|Full)[^|]*\| (\d+) \| (\d+) \| (\d+) \| ([\d.]+) \| ([\d.]+) \|", page, re.M)
    assert len(overall) == 2 and quoted == overall


@pytest.mark.parametrize("fixture", sorted((ROOT / "fixtures" / "limitations").rglob("*.*")),
                         ids=lambda p: p.name)
def test_documented_limitations_are_on_the_page(fixture) -> None:
    marked = [
        line.split("#")[0].split("//")[0].strip()
        for line in fixture.read_text(encoding="utf-8").splitlines()
        if re.search(r"(?:#|//)\s*(expect-missed|known-fp):", line)
    ]
    assert marked
    for code in marked:
        assert code in DOC, f"{fixture.name}: `{code}` is not shown in docs/rules.md"
