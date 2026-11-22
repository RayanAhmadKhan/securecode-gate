"""Python rules PY001-PY003 against fixtures/vulnerable/python and fixtures/safe/python.

Vulnerable fixtures mark each expected finding with `# expect: <RULE_ID>` on the reported
line, so the expectations live next to the code they describe.
"""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest

from backend.app.engine.runner import run_scan, scan_directory

ROOT = Path(__file__).resolve().parents[1]
VULNERABLE = ROOT / "fixtures" / "vulnerable" / "python"
SAFE = ROOT / "fixtures" / "safe" / "python"
MARKER = re.compile(r"#\s*expect:\s*([A-Z]+\d{3}(?:\s*,\s*[A-Z]+\d{3})*)")


def expected_markers(directory: Path) -> set[tuple[str, int, str]]:
    expected = set()
    for file in sorted(directory.rglob("*.py")):
        rel = file.relative_to(directory).as_posix()
        for number, text in enumerate(file.read_text(encoding="utf-8").splitlines(), start=1):
            match = MARKER.search(text)
            if match:
                for rule_id in match.group(1).split(","):
                    expected.add((rel, number, rule_id.strip()))
    return expected


@pytest.fixture(scope="module")
def vulnerable_result():
    return run_scan(VULNERABLE, None)


def by_line(result, file: str, line: int):
    [finding] = [f for f in result.findings if f.file_path == file and f.line == line]
    return finding


def test_every_marked_line_is_detected_and_nothing_else(vulnerable_result) -> None:
    expected = expected_markers(VULNERABLE)
    actual = {(f.file_path, f.line, f.rule_id) for f in vulnerable_result.findings}
    assert actual == expected
    assert vulnerable_result.skipped == []


def test_at_least_two_positives_per_rule() -> None:
    counts = Counter(rule for _, _, rule in expected_markers(VULNERABLE))
    for rule_id in ("PY001", "PY002", "PY003"):
        assert counts[rule_id] >= 2, rule_id


def test_safe_fixtures_produce_zero_findings() -> None:
    result = run_scan(SAFE, None)
    assert result.findings == [], [(f.file_path, f.line, f.rule_id) for f in result.findings]
    assert result.files_scanned == len(list(SAFE.glob("*.py")))
    assert result.skipped == []


def test_findings_carry_contract_metadata(vulnerable_result) -> None:
    defaults = {"PY001": ("critical", "CWE-95"), "PY002": ("high", "CWE-89"), "PY003": ("high", "CWE-78")}
    for f in vulnerable_result.findings:
        severity, cwe = defaults[f.rule_id]
        assert (f.severity, f.cwe, f.language, f.rule_version) == (severity, cwe, "python", "1.0")
        assert f.confidence in ("high", "medium", "low")
        assert f.message and f.recommendation
        assert {"call", "arg_kind", "confidence_reason"} <= f.evidence.keys()
        assert 0 < len(f.snippet) <= 200
        assert len(f.fingerprint) == 64


# --- confidence and evidence per rule ------------------------------------------------

PY001 = "py001_eval_exec.py"
PY002 = "py002_sql_injection.py"
PY003 = "py003_command_injection.py"


def line_of(file: str, needle: str) -> int:
    for number, text in enumerate((VULNERABLE / file).read_text(encoding="utf-8").splitlines(), start=1):
        if needle in text:
            return number
    raise AssertionError(needle)


@pytest.mark.parametrize(
    ("file", "needle", "confidence", "arg_kind", "extra"),
    [
        (PY001, "return eval(expr)", "high", "untrusted_input", {"source": "request.args", "via_variable": "expr"}),
        (PY001, "exec(code)", "medium", "variable", {}),
        (PY001, 'compile("result = "', "high", "concatenation", {}),
        (PY001, 'eval(f"render', "high", "f-string", {}),
        (PY001, 'exec(request.form["script"])', "high", "untrusted_input", {"source": "request.form"}),
        (PY002, "WHERE name = '\" + name", "high", "concatenation", {"sql_keywords": True}),
        (PY002, 'f"SELECT * FROM orders', "high", "f-string", {}),
        (PY002, "cursor.execute(query)", "high", "percent_format", {"via_variable": "query"}),
        (PY002, "cursor.execute(sql)", "high", "format", {"via_variable": "sql"}),
        (PY002, "cursor.execute(q)", "high", "concatenation", {"via_variable": "q", "sql_keywords": True}),
        (PY003, 'os.system("ping', "high", "concatenation", {"call": "os.system", "shell": "implicit"}),
        (PY003, "subprocess.run(f", "high", "f-string", {"shell": "shell=True"}),
        (PY003, "sp.call(", "high", "concatenation", {"call": "subprocess.call"}),
        (PY003, "run_command(target)", "medium", "variable", {"call": "os.system"}),
        (PY003, "sys.argv[1]", "high", "untrusted_input", {"source": "sys.argv"}),
        (PY003, "getoutput(", "high", "format", {"call": "subprocess.getoutput"}),
    ],
)
def test_confidence_and_evidence(vulnerable_result, file, needle, confidence, arg_kind, extra) -> None:
    finding = by_line(vulnerable_result, file, line_of(file, needle))
    assert finding.confidence == confidence
    assert finding.evidence["arg_kind"] == arg_kind
    for key, value in extra.items():
        assert finding.evidence[key] == value


def scan_code(tmp_path: Path, code: str, rule_config=None):
    (tmp_path / "sample.py").write_text(code, encoding="utf-8")
    return scan_directory(tmp_path, rule_config)


def test_shell_true_with_literal_command_is_low_confidence(tmp_path) -> None:
    [finding] = scan_code(tmp_path, 'import subprocess\nsubprocess.run("ls -l", shell=True)\n')
    assert (finding.rule_id, finding.confidence, finding.evidence["arg_kind"]) == ("PY003", "low", "literal")


def test_plain_variable_query_is_not_reported(tmp_path) -> None:
    # Documented limitation: without seeing how `sql` was built we do not guess.
    assert scan_code(tmp_path, "def run(cur, sql):\n    cur.execute(sql)\n") == []


def test_sqlalchemy_text_wrapper_is_unwrapped(tmp_path) -> None:
    code = "from sqlalchemy import text\ndef q(s, n):\n    s.execute(text(f\"SELECT * FROM t WHERE n = '{n}'\"))\n"
    [finding] = scan_code(tmp_path, code)
    assert (finding.rule_id, finding.evidence["arg_kind"]) == ("PY002", "f-string")


def test_non_sql_execute_with_fstring_is_medium(tmp_path) -> None:
    [finding] = scan_code(tmp_path, 'def go(runner, job):\n    runner.execute(f"job-{job}")\n')
    assert finding.confidence == "medium"
    assert finding.evidence["sql_keywords"] is False


def test_messages_are_specific(vulnerable_result) -> None:
    finding = by_line(vulnerable_result, PY001, line_of(PY001, "return eval(expr)"))
    assert "request.args" in finding.message
    assert "eval()" in finding.message
