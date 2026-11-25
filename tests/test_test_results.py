"""docs/test-plan.md stays honest, and scripts/make_test_results.py reports it correctly.

- Every test a plan row cites must exist: a renamed or deleted test makes CI fail here instead of
  leaving a row that claims "Pass" with nothing behind it.
- The generator matches plan references to JUnit test cases (whole file, exact name, all
  parameters of a name, one parameter) and only passes a row whose every reference ran and passed.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import make_test_results as mtr  # noqa: E402


# --- the real plan --------------------------------------------------------------------------


def test_plan_has_every_section_and_rows() -> None:
    rows = mtr.read_plan(mtr.PLAN)
    sections = {row.section.split(" ")[0] for row in rows}
    assert sections == {"T1", "T2", "T3", "T4", "T5", "T-final"}
    assert len({row.row_id for row in rows}) == len(rows), "duplicate row ids"
    assert all(row.refs for row in rows), [row.row_id for row in rows if not row.refs]


@pytest.mark.parametrize("ref", sorted({ref for row in mtr.read_plan(mtr.PLAN) for ref in row.refs}))
def test_every_cited_test_exists(ref: str) -> None:
    path, _, rest = ref.partition("::")
    source = (ROOT / path).read_text(encoding="utf-8")
    for part in rest.split("::") if rest else []:
        name = part.split("[", 1)[0]
        assert re.search(rf"^\s*(?:async\s+)?(?:def|class)\s+{re.escape(name)}\b", source, re.M), ref


def test_rows_are_in_numeric_order_within_each_section() -> None:
    rows = mtr.read_plan(mtr.PLAN)
    for section in {row.section for row in rows}:
        numbers = [int(re.search(r"\.(\d+)", row.row_id).group(1)) for row in rows if row.section == section]
        assert numbers == sorted(numbers), section


# --- the generator on a small example -------------------------------------------------------

PLAN = """# Plan
## T1 — Example
| ID | Input | Expected | Actual | Test | Status |
|---|---|---|---|---|---|
| T1.1 | whole file | ok | ok | `tests/test_a.py` | Pass |
| T1.2 | one name, all params | ok | ok | `tests/test_a.py::test_p` | Pass |
| T1.3 | one param | ok | ok | `tests/test_a.py::test_p[x]` | Pass |
| T1.4 | class method | ok | ok | `tests/test_b.py::TestC::test_m` | Pass |
## T-final — More
| TF.1 | a failure | ok | ok | `tests/test_b.py::test_fails` | Pass |
| TF.2 | renamed test | ok | ok | `tests/test_a.py::test_one`; `tests/test_a.py::test_gone` | Pass |
| TF.3 | only skipped | ok | ok | `tests/test_b.py::test_skip` | Pass |
"""

JUNIT = """<?xml version="1.0"?><testsuites><testsuite name="pytest">
<testcase classname="tests.test_a" name="test_one"/>
<testcase classname="tests.test_a" name="test_p[x]"/>
<testcase classname="tests.test_a" name="test_p[y]"/>
<testcase classname="tests.test_a" name="test_px"/>
<testcase classname="tests.test_b.TestC" name="test_m"/>
<testcase classname="tests.test_b" name="test_fails"><failure message="boom"/></testcase>
<testcase classname="tests.test_b" name="test_skip"><skipped message="no node"/></testcase>
</testsuite></testsuites>
"""


@pytest.fixture
def example(tmp_path):
    plan, junit, out = tmp_path / "plan.md", tmp_path / "junit.xml", tmp_path / "results.md"
    plan.write_text(PLAN, encoding="utf-8")
    junit.write_text(JUNIT, encoding="utf-8")
    out.write_text(f"# Results\n\nHand-written intro.\n\n{mtr.START}\nold\n{mtr.END}\n\nHand-written end.\n",
                   encoding="utf-8")
    return plan, junit, out


def test_rows_are_matched_and_scored(example) -> None:
    plan, junit, _ = example
    rows = {row.row_id: row for row in mtr.read_plan(plan)}
    mtr.link_rows(list(rows.values()), mtr.read_junit(junit))
    assert {k: (r.status, len(r.matched)) for k, r in rows.items()} == {
        "T1.1": ("Pass", 4),  # every test in the file, not test_b's
        "T1.2": ("Pass", 2),  # test_p[x], test_p[y], but not test_px
        "T1.3": ("Pass", 1),
        "T1.4": ("Pass", 1),
        "TF.1": ("Fail", 1),
        "TF.2": ("No test found", 1),  # one reference resolves, the other is stale
        "TF.3": ("Skipped", 1),
    }
    assert rows["TF.2"].missing == ["tests/test_a.py::test_gone"]


def test_only_the_generated_block_is_rewritten(example) -> None:
    plan, junit, out = example
    assert mtr.main([str(junit), "--plan", str(plan), "--output", str(out)]) == 1  # 4/7 < 80 %
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# Results\n\nHand-written intro.\n\n" + mtr.START)
    assert text.endswith(mtr.END + "\n\nHand-written end.\n")
    assert "old" not in text
    assert "**4 / 7 (57%)**" in text
    assert "| TF.1 | a failure | ❌ Fail | 0/1 passed | [`test_b.py::test_fails`](../tests/test_b.py) |" in text


def test_check_flag_and_threshold(example, tmp_path) -> None:
    plan, junit, out = example
    passing = tmp_path / "passing.md"
    passing.write_text("\n".join(line for line in PLAN.splitlines() if not line.startswith("| TF")),
                       encoding="utf-8")
    assert mtr.main([str(junit), "--plan", str(passing), "--output", str(out)]) == 0
    assert mtr.main([str(junit), "--plan", str(passing), "--output", str(out), "--check"]) == 0
    assert mtr.main([str(junit), "--plan", str(plan), "--output", str(out), "--check"]) == 1


def test_missing_markers_are_refused(example) -> None:
    plan, junit, out = example
    out.write_text("# hand-written only\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        mtr.main([str(junit), "--plan", str(plan), "--output", str(out)])
