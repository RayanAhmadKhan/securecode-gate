"""T2: engine precision/recall on the labelled fixtures (scripts/run_eval.py).

Core set (vulnerable + safe, incl. tricky cases): every rule must keep precision and recall >= 0.9.
Full set (core + fixtures/limitations): overall precision/recall >= 0.9, and every miss or false
alarm must be one that is labelled in the fixtures as a known limitation (no surprises).
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("run_eval", ROOT / "scripts" / "run_eval.py")
run_eval = importlib.util.module_from_spec(_spec)
sys.modules["run_eval"] = run_eval  # dataclasses look their module up while the script loads
_spec.loader.exec_module(run_eval)

PRECISION_MIN = 0.9
RECALL_MIN = 0.9


@pytest.fixture(scope="module")
def core():
    return run_eval.evaluate(run_eval.CORE_SETS, repeat=1)


@pytest.fixture(scope="module")
def full():
    return run_eval.evaluate(run_eval.FULL_SETS, repeat=1)


def test_every_rule_has_positive_fixtures(core):
    for rule_id, counts in core.per_rule.items():
        assert counts.tp + counts.fn >= 3, f"{rule_id} needs at least 3 labelled positives"


@pytest.mark.parametrize("rule_id", ["PY001", "PY002", "PY003", "PY004", "PY005", "PY006",
                                     "JS001", "JS002", "JS003", "JS004", "GEN001"])
def test_core_precision_and_recall_per_rule(core, rule_id):
    counts = core.per_rule[rule_id]
    assert counts.precision is not None and counts.precision >= PRECISION_MIN, (rule_id, counts)
    assert counts.recall is not None and counts.recall >= RECALL_MIN, (rule_id, counts)


def test_core_has_no_false_positives_on_safe_fixtures(core):
    safe = [m for m in core.false_positives if m.file.startswith("safe/")]
    assert safe == []


def test_full_set_overall_thresholds(full):
    assert full.overall.precision >= PRECISION_MIN
    assert full.overall.recall >= RECALL_MIN


def test_full_set_has_only_documented_misses(full):
    unexpected = [m for m in full.false_positives + full.false_negatives if not m.known]
    assert unexpected == []
    # the limitation fixtures are actually exercised (otherwise the numbers above are optimistic)
    assert any(m.known for m in full.false_positives)
    assert any(m.known for m in full.false_negatives)


def test_tricky_cases_are_in_the_core_set(core):
    files = {p.relative_to(run_eval.FIXTURES).as_posix() for p in run_eval.fixture_files(run_eval.CORE_SETS)}
    for name in ("safe/python/tricky_negatives.py", "safe/javascript/tricky_negatives.js",
                 "vulnerable/python/tricky_positives.py", "vulnerable/javascript/tricky_positives.js"):
        assert name in files


def test_markers_parse_lists_and_kinds(tmp_path):
    sample = tmp_path / "x.py"
    sample.write_text("a()  # expect: PY001, PY003\nb()  # expect-missed: PY002\nc()  # known-fp: PY005\n",
                      encoding="utf-8")
    labels = run_eval.read_labels(sample)
    assert labels.positives == {(1, "PY001"), (1, "PY003"), (2, "PY002")}
    assert labels.expected_missed == {(2, "PY002")}
    assert labels.known_fp == {(3, "PY005")}


def test_percentile_nearest_rank():
    assert run_eval.percentile([1.0, 2.0, 3.0, 4.0], 95) == 4.0
    assert run_eval.percentile([5.0], 95) == 5.0
    assert run_eval.percentile(list(map(float, range(1, 101))), 95) == 95.0


def test_report_renders_required_fields(core, full, tmp_path):
    full.latencies_ms = [1.0, 2.0, 3.0]
    text = run_eval.render(core, full, repeat=1, date="2026-01-01")
    for needle in ("2026-01-01", "Engine version", run_eval.ENGINE_VERSION, "Rule config version",
                   "| Rule | TP | FP | FN | Precision | Recall |", "p95 (ms)", "Known limitations"):
        assert needle in text


def test_cli_writes_report(tmp_path):
    out = tmp_path / "evaluation.md"
    assert run_eval.main(["--output", str(out), "--repeat", "1"]) == 0
    assert "SecureCode Gate — Engine Evaluation" in out.read_text(encoding="utf-8")
