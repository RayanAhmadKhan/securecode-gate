"""Engine robustness (Ikhlas): hostile files are skipped with a reason, never crash or stall a scan.

- Size cap: files over MAX_FILE_BYTES are skipped as "too_large" without being parsed.
- Time budget: a file that uses up FILE_TIME_BUDGET_SECONDS is skipped as "timeout", keeps
  none of its findings, and the rest of the scan continues. Tests use a fake clock, so they are
  deterministic on any machine.
- Odd encodings and line breaks: snippets always come from the line the parser reported.
- Deep nesting: rejected by the parser, or analysed without recursion and in bounded time.
- Rule config errors are readable and never reflect client-chosen keys (issue #18).
"""
from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from backend.app.engine import budget, js_analysis, python_analysis, runner
from backend.app.engine.parsers import parse_javascript, parse_python
from backend.app.engine.rule_config import RuleConfigError, load_rule_config
from backend.app.engine.runner import run_scan

SINK_PY = "import os\n\ndef run(cmd):\n    os.system(cmd)\n"
SINK_JS = "function run(x) {\n  eval(x);\n}\n"


def write(root: Path, rel: str, content: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8", newline="")  # keep \r and \x0c exactly
    else:
        path.write_bytes(content)
    return path


def skipped(result) -> dict[str, str]:
    return {s.path: s.reason for s in result.skipped}


# --- size cap ----------------------------------------------------------------------------------


def test_files_over_the_size_cap_are_skipped_and_the_scan_continues(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(runner, "MAX_FILE_BYTES", 200)
    write(tmp_path, "big.py", SINK_PY + "#" * 200)
    write(tmp_path, "exact.js", SINK_JS + "/" * (200 - len(SINK_JS) - 1) + "\n")
    write(tmp_path, "small.py", SINK_PY)
    result = run_scan(tmp_path)
    assert skipped(result) == {"big.py": "too_large"}
    assert result.files_scanned == 2
    assert {(f.file_path, f.rule_id) for f in result.findings} == {("exact.js", "JS001"), ("small.py", "PY003")}


def test_the_default_size_cap_is_one_megabyte() -> None:
    assert runner.MAX_FILE_BYTES == 1024 * 1024


# --- time budget -------------------------------------------------------------------------------


@pytest.fixture
def fake_clock(monkeypatch):
    """Every clock read advances time by 1 ms, so "time" is a count of budget checks."""
    ticks = itertools.count()
    monkeypatch.setattr(budget.time, "monotonic", lambda: next(ticks) / 1000)


def test_a_file_that_runs_out_of_time_is_skipped_without_partial_findings(tmp_path, monkeypatch, fake_clock) -> None:
    # Small files read the clock a few dozen times; the long chain needs thousands of reads.
    monkeypatch.setattr(runner, "FILE_TIME_BUDGET_SECONDS", 0.5)
    write(tmp_path, "a_small.py", SINK_PY)
    write(tmp_path, "b_slow.js", "eval(x);\nvar y = a" + ".b" * 300_000 + ";\n")
    write(tmp_path, "c_small.js", SINK_JS)
    result = run_scan(tmp_path)
    assert skipped(result) == {"b_slow.js": "timeout"}
    assert result.files_scanned == 2
    assert {f.file_path for f in result.findings} == {"a_small.py", "c_small.js"}  # nothing from b_slow.js


def test_the_whole_scan_has_a_budget_and_keeps_earlier_findings(tmp_path, monkeypatch, fake_clock) -> None:
    # Each small file reads the clock a few dozen times; the scan has room for only some of them.
    monkeypatch.setattr(runner, "SCAN_TIME_BUDGET_SECONDS", 0.03)
    for name in "abcdefghij":
        write(tmp_path, f"{name}.py", SINK_PY)
    result = run_scan(tmp_path)
    reasons = skipped(result)
    assert set(reasons.values()) == {"scan_timeout"}
    scanned = sorted({f.file_path for f in result.findings})
    assert 1 <= len(scanned) < 10 and len(scanned) + len(reasons) == 10
    assert scanned == [f"{n}.py" for n in "abcdefghij"[: len(scanned)]]  # files in order, then the cut-off
    assert result.files_scanned == len(scanned)


def test_a_file_cut_off_by_the_scan_budget_is_reported_as_scan_timeout(tmp_path, monkeypatch, fake_clock) -> None:
    monkeypatch.setattr(runner, "FILE_TIME_BUDGET_SECONDS", 1000)  # only the scan budget can stop it
    monkeypatch.setattr(runner, "SCAN_TIME_BUDGET_SECONDS", 0.5)
    write(tmp_path, "a_slow.js", "eval(x);\nvar y = a" + ".b" * 300_000 + ";\n")
    write(tmp_path, "b_small.py", SINK_PY)
    result = run_scan(tmp_path)
    assert skipped(result) == {"a_slow.js": "scan_timeout", "b_small.py": "scan_timeout"}
    assert result.findings == []


def test_the_default_scan_budget() -> None:
    assert runner.SCAN_TIME_BUDGET_SECONDS == 120
    assert runner.SCAN_TIME_BUDGET_SECONDS > runner.FILE_TIME_BUDGET_SECONDS


def test_with_no_time_left_every_file_times_out_and_nothing_crashes(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(runner, "FILE_TIME_BUDGET_SECONDS", -1)
    write(tmp_path, "a.py", SINK_PY)
    write(tmp_path, "b.js", SINK_JS)
    result = run_scan(tmp_path)
    assert skipped(result) == {"a.py": "timeout", "b.js": "timeout"}
    assert result.findings == [] and result.files_scanned == 0


@pytest.mark.parametrize("language", ["python", "javascript"])
def test_tree_walks_stop_when_the_budget_runs_out(language) -> None:
    if language == "python":
        tree = parse_python("x = [" + ", ".join(["1"] * 5000) + "]\n", "t.py")
        walk = python_analysis.walk
    else:
        tree = parse_javascript("var x = [" + ", ".join(["1"] * 5000) + "];\n").root_node
        walk = js_analysis.iter_nodes
    with budget.file_budget(-1), pytest.raises(budget.FileTimeout):
        for _ in walk(tree):
            pass
    assert not budget.expired()  # the deadline does not leak past the file
    assert sum(1 for _ in walk(tree)) > budget.CHECK_EVERY  # and outside a budget nothing stops


def test_a_timeout_inside_a_rule_is_not_reported_as_a_rule_error(tmp_path, monkeypatch) -> None:
    def slow_rule(*_args):
        raise budget.FileTimeout

    rule = next(r for r in runner.rules_for_language("python") if r.id == "PY003")
    monkeypatch.setattr(type(rule), "check", slow_rule)
    write(tmp_path, "a.py", SINK_PY)
    assert skipped(run_scan(tmp_path)) == {"a.py": "timeout"}


# --- encodings and line breaks -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "content", "line", "snippet"),
    [
        ("formfeed.py", "import os\n\x0c\ndef f(cmd):\n    os.system(cmd)\n", 4, "os.system(cmd)"),
        ("u2028.py", "s = 'a b'\nimport os\nos.system(cmd)\n", 3, "os.system(cmd)"),
        ("cr_only.py", "import os\rdef f(cmd):\r    os.system(cmd)\r", 3, "os.system(cmd)"),
        ("crlf.py", "import os\r\ndef f(cmd):\r\n    os.system(cmd)\r\n", 3, "os.system(cmd)"),
        ("formfeed.js", "var a = 1;\n\x0c\neval(y);\n", 3, "eval(y);"),
        ("u2028.js", "var s = 'a b';\neval(y);\n", 2, "eval(y);"),
        ("cr_only.js", "var a = 1;\reval(y);\r", 2, "eval(y);"),
        ("crlf.js", "var a = 1;\r\neval(y);\r\n", 2, "eval(y);"),
    ],
    ids=["formfeed.py", "u2028.py", "cr_only.py", "crlf.py", "formfeed.js", "u2028.js", "cr_only.js", "crlf.js"],
)
def test_snippets_come_from_the_reported_line(tmp_path, name, content, line, snippet) -> None:
    write(tmp_path, name, content)
    [finding] = run_scan(tmp_path).findings
    assert (finding.line, finding.snippet) == (line, snippet)


@pytest.mark.parametrize(
    ("name", "content", "reason"),
    [
        ("utf16.py", "eval(x)\n".encode("utf-16"), "not_utf8"),
        ("latin1.py", "# caf\xe9\neval(x)\n".encode("latin-1"), "not_utf8"),
        ("nul.js", b"eval(x);\x00\x01\x02", "binary"),
        ("png.js", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "not_utf8"),
    ],
    ids=["utf16", "latin1", "nul_bytes", "png_header"],
)
def test_binary_and_non_utf8_files_are_skipped(tmp_path, name, content, reason) -> None:
    write(tmp_path, name, content)
    write(tmp_path, "ok.py", SINK_PY)
    result = run_scan(tmp_path)
    assert skipped(result) == {name: reason}
    assert result.files_scanned == 1


def test_utf8_bom_is_accepted(tmp_path) -> None:
    write(tmp_path, "bom.py", "﻿" + SINK_PY)
    [finding] = run_scan(tmp_path).findings
    assert (finding.line, finding.snippet) == (4, "os.system(cmd)")


# --- deep nesting ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "content", "reason"),
    [
        ("lists.py", "x = " + "[" * 5000 + "]" * 5000 + "\n", "syntax_error"),
        ("binop.py", "x = " + " + ".join(["a"] * 200_000) + "\n", "unparseable"),
        ("attrs.py", "x = a" + ".b" * 50_000 + "\n", "unparseable"),
    ],
    ids=["lists", "binop", "attrs"],
)
def test_python_too_deep_to_parse_is_skipped(tmp_path, name, content, reason) -> None:
    write(tmp_path, name, content)
    assert skipped(run_scan(tmp_path)) == {name: reason}


@pytest.mark.parametrize(
    "content",
    [
        "var x = " + "[" * 20_000 + "]" * 20_000 + ";\neval(y);\n",
        "eval(" + "(" * 20_000 + "y" + ")" * 20_000 + ");\n",
        "var x = a" + ".b" * 20_000 + ";\neval(y);\n",
    ],
    ids=["arrays", "parens", "member_chain"],
)
def test_deeply_nested_javascript_is_analysed(tmp_path, content) -> None:
    write(tmp_path, "deep.js", content)
    result = run_scan(tmp_path)
    assert result.skipped == []
    assert [f.rule_id for f in result.findings] == ["JS001"]


def test_dotted_reads_a_bounded_prefix_and_still_finds_untrusted_sources() -> None:
    tree = parse_javascript("eval(req.query.a" + ".b" * 20_000 + ");\n")
    ctx = js_analysis.JsContext(tree)
    call = ctx.calls[0]
    member = js_analysis.call_arguments(call)[0]
    assert len(ctx.dotted(member)) <= js_analysis.MAX_DOTTED_BYTES
    assert ctx.untrusted_source(member) == "req.query"


# --- rule config messages (issue #18) ----------------------------------------------------------


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"rules": {"GEN001": {"severity": "nope"}}},
         "invalid rule config: rules.GEN001.severity: must be one of critical, high, medium or low"),
        ({"rules": {"PY001": {"enabled": "yes"}}}, "invalid rule config: rules.PY001.enabled: must be true or false"),
        ({"min_confidence": "sure"}, "invalid rule config: min_confidence: must be one of high, medium or low"),
        ({"version": 0}, "invalid rule config: version: must be at least 1"),
        ({"rules": []}, "invalid rule config: rules: must be an object"),
    ],
)
def test_rule_config_errors_are_plain_words(config, message) -> None:
    with pytest.raises(RuleConfigError) as excinfo:
        load_rule_config(config)
    assert str(excinfo.value) == message


@pytest.mark.parametrize(
    "config",
    [
        {"rules": {"CANARY<b>": {"enabled": True}}},
        {"rules": {"CANARY<b>": {"severity": "nope"}}},
        {"rules": {"PY001": {"CANARY<b>": False}}},
        {"CANARY<b>": 1},
    ],
    ids=["unknown_rule", "unknown_rule_bad_value", "unknown_field", "unknown_top_level"],
)
def test_rule_config_errors_never_reflect_client_keys(config) -> None:
    with pytest.raises(RuleConfigError) as excinfo:
        load_rule_config(config)
    message = str(excinfo.value)
    assert "CANARY" not in message and "<b>" not in message
    assert "_error" not in message and "_type" not in message and "forbidden" not in message
