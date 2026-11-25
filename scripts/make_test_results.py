"""Build the results table in docs/test-results.md from a real pytest run.

Usage (from the project root):
    python -m pytest -q --junitxml=results.xml
    python scripts/make_test_results.py results.xml            # rewrites docs/test-results.md
    python scripts/make_test_results.py results.xml --check    # also exit 1 if a row did not pass

Every row of docs/test-plan.md names the tests that prove it (`tests/x.py::test_y[param]`, or a
whole file `tests/x.py`). A row passes only when at least one referenced test ran and none failed,
so a row whose test was renamed or deleted shows up as "No test found" instead of silently passing.
Only the part of docs/test-results.md between the GENERATED markers is replaced; the rest is
written by hand.
"""
from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET  # noqa: S405 - parses our own pytest output, not untrusted XML
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PLAN = PROJECT_ROOT / "docs" / "test-plan.md"
RESULTS = PROJECT_ROOT / "docs" / "test-results.md"
START = "<!-- GENERATED: start (scripts/make_test_results.py) -->"
END = "<!-- GENERATED: end -->"
MIN_PASS_RATE = 0.8

SECTION = re.compile(r"^##\s+(T[\w-]*)\s+[—-]\s+(.+?)\s*$")
TEST_REF = re.compile(r"`(tests/[\w/.-]+\.py(?:::[^`]+)?)`")


@dataclass(frozen=True)
class TestCase:
    path: str  # tests/test_x.py
    parts: tuple[str, ...]  # (class..., name)
    outcome: str  # "passed" | "failed" | "skipped"


@dataclass
class Row:
    section: str
    row_id: str
    what: str
    refs: list[str]
    matched: list[TestCase] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)  # refs that matched no test case

    @property
    def status(self) -> str:
        outcomes = {case.outcome for case in self.matched}
        if not self.matched or self.missing:
            return "No test found"
        if "failed" in outcomes:
            return "Fail"
        if outcomes == {"skipped"}:
            return "Skipped"
        return "Pass"


def read_junit(path: Path) -> list[TestCase]:
    cases = []
    for node in ET.parse(path).getroot().iter("testcase"):  # noqa: S314 - our own file
        # classname is "tests.test_x" or "tests.test_x.TestClass"
        dotted = node.get("classname", "").split(".")
        path_parts, class_parts = dotted[:2], dotted[2:]
        if node.find("failure") is not None or node.find("error") is not None:
            outcome = "failed"
        elif node.find("skipped") is not None:
            outcome = "skipped"
        else:
            outcome = "passed"
        cases.append(TestCase("/".join(path_parts) + ".py", (*class_parts, node.get("name", "")), outcome))
    return cases


def read_plan(path: Path) -> list[Row]:
    rows, section = [], ""
    for line in path.read_text(encoding="utf-8").splitlines():
        heading = SECTION.match(line)
        if heading:
            section = f"{heading.group(1)} — {heading.group(2)}"
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]
        if len(cells) >= 3 and re.fullmatch(r"T[\w-]*\.\d+\w*", cells[0]):
            rows.append(Row(section, cells[0], cells[1], TEST_REF.findall(line)))
    return rows


def matches(ref: str, case: TestCase) -> bool:
    path, _, rest = ref.partition("::")
    if path != case.path:
        return False
    if not rest:
        return True  # the whole file
    wanted = tuple(rest.split("::"))
    if len(wanted) != len(case.parts) or wanted[:-1] != case.parts[:-1]:
        return False
    name, last = case.parts[-1], wanted[-1]
    return name == last or ("[" not in last and name.startswith(last + "["))


def link_rows(rows: list[Row], cases: list[TestCase]) -> None:
    for row in rows:
        row.matched = [case for case in cases if any(matches(ref, case) for ref in row.refs)]
        row.missing = [ref for ref in row.refs if not any(matches(ref, case) for case in cases)]


def _short(text: str, limit: int = 110) -> str:
    text = re.sub(r"\s+", " ", text).replace("|", "\\|")
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0] + " …"


def _links(refs: list[str]) -> str:
    out = []
    for ref in refs:
        path, _, rest = ref.partition("::")
        label = Path(path).name + (f"::{rest}" if rest else "")
        out.append(f"[`{label}`](../{path})")
    return "<br>".join(out)


def render(rows: list[Row], cases: list[TestCase]) -> str:
    passed = sum(row.status == "Pass" for row in rows)
    counts = {o: sum(c.outcome == o for c in cases) for o in ("passed", "failed", "skipped")}
    rate = passed / len(rows) if rows else 0.0
    lines = [
        START,
        "",
        "### Summary",
        "",
        "| | Result |",
        "|---|---|",
        f"| Test-plan rows passing | **{passed} / {len(rows)} ({rate:.0%})**, target ≥ {MIN_PASS_RATE:.0%} |",
        f"| Rows failing / no test found / skipped | {sum(r.status == 'Fail' for r in rows)} / "
        f"{sum(r.status == 'No test found' for r in rows)} / {sum(r.status == 'Skipped' for r in rows)} |",
        f"| pytest test cases | {len(cases)}: {counts['passed']} passed, {counts['failed']} failed, "
        f"{counts['skipped']} skipped |",
        "",
    ]
    section = None
    for row in rows:
        if row.section != section:
            section = row.section
            lines += ["", f"### {section}", "", "| ID | What is tested | Result | Tests run | Linked tests |",
                      "|---|---|---|---|---|"]
        ran = len(row.matched)
        ok = sum(c.outcome == "passed" for c in row.matched)
        skipped = sum(c.outcome == "skipped" for c in row.matched)
        tally = f"{ok}/{ran} passed" + (f", {skipped} skipped" if skipped else "")
        mark = {"Pass": "✅ Pass", "Fail": "❌ Fail", "Skipped": "⚠️ Skipped"}.get(row.status, "❌ No test found")
        lines.append(f"| {row.row_id} | {_short(row.what)} | {mark} | {tally if ran else '—'} | {_links(row.refs)} |")
    lines += ["", END]
    return "\n".join(lines)


def write(output: Path, generated: str) -> None:
    text = output.read_text(encoding="utf-8") if output.exists() else f"# Test results\n\n{START}\n{END}\n"
    if START not in text or END not in text:
        raise SystemExit(f"{output} has no GENERATED markers")
    before, rest = text.split(START, 1)
    after = rest.split(END, 1)[1]
    output.write_text(before + generated + after, encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("junit", type=Path, help="pytest --junitxml output")
    parser.add_argument("--plan", type=Path, default=PLAN)
    parser.add_argument("--output", type=Path, default=RESULTS)
    parser.add_argument("--check", action="store_true", help="exit 1 unless every row passes")
    args = parser.parse_args(argv)

    cases = read_junit(args.junit)
    rows = read_plan(args.plan)
    link_rows(rows, cases)
    write(args.output, render(rows, cases))

    not_passing = [row for row in rows if row.status != "Pass"]
    for row in not_passing:
        print(f"{row.row_id}: {row.status} {row.missing or ''}", file=sys.stderr)
    print(f"{len(rows) - len(not_passing)}/{len(rows)} rows pass")
    if len(rows) - len(not_passing) < MIN_PASS_RATE * len(rows):
        return 1
    return 1 if args.check and not_passing else 0


if __name__ == "__main__":
    raise SystemExit(main())
