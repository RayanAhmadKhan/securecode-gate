"""JavaScript rules JS001-JS004 and GEN001 against fixtures/vulnerable/javascript and fixtures/safe/javascript.

Vulnerable fixtures mark each expected finding with `// expect: <RULE_ID>` on the reported line.
"""
from __future__ import annotations

import re
import time
from collections import Counter
from pathlib import Path

import pytest

from backend.app.engine.runner import run_scan, scan_directory

ROOT = Path(__file__).resolve().parents[1]
VULNERABLE = ROOT / "fixtures" / "vulnerable" / "javascript"
SAFE = ROOT / "fixtures" / "safe" / "javascript"
MARKER = re.compile(r"//\s*expect:\s*([A-Z]+\d{3}(?:\s*,\s*[A-Z]+\d{3})*)")
CONTRACT = {
    "JS001": ("critical", "CWE-95"), "JS002": ("high", "CWE-79"), "JS003": ("high", "CWE-78"),
    "JS004": ("high", "CWE-89"), "GEN001": ("high", "CWE-798"),
}


def expected_markers(directory: Path) -> set[tuple[str, int, str]]:
    expected = set()
    for file in sorted(directory.glob("*.js")):
        for number, text in enumerate(file.read_text(encoding="utf-8").splitlines(), start=1):
            match = MARKER.search(text)
            if match:
                for rule_id in match.group(1).split(","):
                    expected.add((file.name, number, rule_id.strip()))
    return expected


@pytest.fixture(scope="module")
def result():
    return run_scan(VULNERABLE, None)


def line_of(file: str, needle: str) -> int:
    for number, text in enumerate((VULNERABLE / file).read_text(encoding="utf-8").splitlines(), start=1):
        if needle in text:
            return number
    raise AssertionError(needle)


def finding_at(result, file: str, needle: str):
    line = line_of(file, needle)
    [finding] = [f for f in result.findings if f.file_path == file and f.line == line]
    return finding


def scan_js(tmp_path: Path, code: str, config=None):
    (tmp_path / "sample.js").write_text(code, encoding="utf-8")
    return scan_directory(tmp_path, config)


# --- fixtures --------------------------------------------------------------------------------------


def test_every_marked_line_is_detected_and_nothing_else(result) -> None:
    actual = {(f.file_path, f.line, f.rule_id) for f in result.findings}
    assert actual == expected_markers(VULNERABLE)
    assert result.skipped == []


def test_at_least_two_positives_per_rule() -> None:
    counts = Counter(rule for _, _, rule in expected_markers(VULNERABLE))
    for rule_id in CONTRACT:
        assert counts[rule_id] >= 2, rule_id


def test_safe_fixtures_produce_zero_findings() -> None:
    safe = run_scan(SAFE, None)
    assert safe.findings == [], [(f.file_path, f.line, f.rule_id) for f in safe.findings]
    assert safe.skipped == []
    assert safe.files_scanned == len(list(SAFE.glob("*.js")))


def test_findings_carry_contract_metadata(result) -> None:
    for f in result.findings:
        assert (f.severity, f.cwe, f.language) == (*CONTRACT[f.rule_id], "javascript")
        assert f.message and f.recommendation and "confidence_reason" in f.evidence
        assert 0 < len(f.snippet) <= 200 and len(f.fingerprint) == 64


JS001, JS002, JS003, JS004, GEN = "js001_eval.js", "js002_xss.js", "js003_command.js", "js004_sql.js", "gen001_secrets.js"


@pytest.mark.parametrize(
    ("file", "needle", "confidence", "evidence"),
    [
        (JS001, "eval(req.query.expr)", "high", {"call": "eval", "arg_kind": "untrusted_input", "source": "req.query"}),
        (JS001, "eval(code)", "medium", {"arg_kind": "variable"}),
        (JS001, "new Function", "high", {"call": "Function", "arg_kind": "concatenation", "source": "window.location.hash"}),
        (JS001, "setTimeout(", "high", {"call": "setTimeout", "arg_kind": "concatenation"}),
        (JS001, "setInterval(", "low", {"call": "setInterval", "arg_kind": "literal"}),
        (JS002, '"<b>" + name', "high", {"sink": "innerHTML", "arg_kind": "concatenation"}),
        (JS002, "innerHTML = comment", "medium", {"sink": "innerHTML", "arg_kind": "variable"}),
        (JS002, "outerHTML", "high", {"sink": "outerHTML", "arg_kind": "template", "source": "location.hash"}),
        (JS002, "document.write", "medium", {"sink": "document.write"}),
        (JS002, "insertAdjacentHTML", "high", {"sink": "insertAdjacentHTML", "arg_kind": "concatenation"}),
        (JS002, "+= extra", "medium", {"sink": "innerHTML", "arg_kind": "variable"}),
        (JS003, 'exec("ping', "high", {"call": "child_process.exec"}),
        (JS003, "cp.execSync", "high", {"call": "child_process.execSync", "arg_kind": "template"}),
        (JS003, "run(", "high", {"call": "child_process.execSync", "source": "req.query"}),
        (JS003, 'require("child_process").exec(cmd)', "high", {"via_variable": "cmd", "arg_kind": "concatenation"}),
        (JS004, "db.query", "high", {"sql_keywords": True, "arg_kind": "concatenation"}),
        (JS004, "pool.query", "high", {"arg_kind": "template", "source": "req.params"}),
        (JS004, "conn.query(sql)", "high", {"via_variable": "sql"}),
        (JS004, "conn.query(q)", "high", {"via_variable": "q", "arg_kind": "concatenation"}),
        (GEN, "apiKey", "high", {"name": "apiKey", "name_strength": "strong"}),
        (GEN, "clientSecret", "high", {"name": "clientSecret"}),
        (GEN, 'authToken = "', "high", {"name": "authToken"}),
        (GEN, "password =", "high", {"name": "password"}),
    ],
)
def test_confidence_and_evidence(result, file, needle, confidence, evidence) -> None:
    finding = finding_at(result, file, needle)
    assert finding.confidence == confidence
    for key, value in evidence.items():
        assert finding.evidence[key] == value


def test_secret_values_are_redacted(result) -> None:
    secrets = re.findall(r'"([A-Za-z0-9]{20,})"', (VULNERABLE / GEN).read_text(encoding="utf-8"))
    assert len(secrets) == 4
    for f in (f for f in result.findings if f.rule_id == "GEN001"):
        assert not any(s in f.snippet + f.message + repr(f.evidence) for s in secrets)


# --- edge cases ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "eval(`2 + 2`);",  # template without substitutions is a literal
        "const x = 'a' + 'b'; eval(x);",  # constant concatenation
        "setTimeout(handler, 10); function handler() {}",
        "const re = /x/; re.exec('a' + input);",
        "const cp = require('child_process'); cp.spawn('ls', [dir]);",
        "el.innerHTML = `<p>static</p>`;",
        "db.query(sql, [id]);",
    ],
)
def test_no_false_positive(tmp_path, code) -> None:
    assert scan_js(tmp_path, code) == []


def test_namespace_and_default_imports_of_child_process(tmp_path) -> None:
    code = (
        'import * as cp from "child_process";\nimport proc from "node:child_process";\n'
        "cp.exec('a ' + x);\nproc.execSync(`b ${y}`);\n"
    )
    assert [f.line for f in scan_js(tmp_path, code)] == [3, 4]


def test_tracing_respects_scope(tmp_path) -> None:
    code = (
        "const cmd = 'ls -l';\n"
        "function f(user) {\n  const cmd = 'rm ' + user;\n  return 1;\n}\n"
        "require('child_process').exec(cmd);\n"  # uses the outer, constant cmd
    )
    assert scan_js(tmp_path, code) == []


def test_jsx_like_syntax_error_is_skipped_not_crashed(tmp_path) -> None:
    (tmp_path / "bad.js").write_text("function ( {\n", encoding="utf-8")
    (tmp_path / "ok.js").write_text("eval(code);\n", encoding="utf-8")
    result = run_scan(tmp_path, None)
    assert [f.file_path for f in result.findings] == ["ok.js"]
    assert [(s.path, s.reason) for s in result.skipped] == [("bad.js", "syntax_error")]


# --- found in review of PR #7 ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "rule_id"),
    [
        ("el.innerHTML = 'a'" + " + x" * 5000 + ";\n", "JS002"),
        ("db.query('SELECT * FROM t WHERE a = '" + " + x" * 5000 + ");\n", "JS004"),
    ],
    ids=["innerHTML", "query"],
)
def test_long_concatenation_chain_is_still_reported(tmp_path, code, rule_id) -> None:
    (tmp_path / "pad.js").write_text(code, encoding="utf-8")
    start = time.monotonic()
    result = run_scan(tmp_path, None)
    # Scope lookups used to climb tree-sitter parents: 2,000 terms took ~100 s. Now well under 1 s.
    assert time.monotonic() - start < 10
    assert [(f.rule_id, f.confidence, f.evidence["arg_kind"]) for f in result.findings] == [
        (rule_id, "high", "concatenation")
    ]
    assert result.skipped == []  # no rule_error from recursion


def test_too_deep_nesting_is_reported_not_lost(tmp_path) -> None:
    (tmp_path / "deep.js").write_text("eval(" + "[" * 3000 + "x" + "]" * 3000 + ");\n", encoding="utf-8")
    result = run_scan(tmp_path, None)
    assert [(f.rule_id, f.evidence["arg_kind"]) for f in result.findings] == [("JS001", "expression")]
    assert result.skipped == []


@pytest.mark.parametrize(
    "code",
    [
        "el.innerHTML = DOMPurify.sanitize(html);",
        "const safe = sanitizeHtml(html); el.insertAdjacentHTML('beforeend', safe);",
    ],
)
def test_known_sanitizers_are_not_reported(tmp_path, code) -> None:
    assert scan_js(tmp_path, code) == []
