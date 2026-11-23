"""Engine core: registry, runner robustness, rule config, snippets/redaction, fingerprints."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from backend.app.engine.rules import all_rules, get_rule, rules_for_language
from backend.app.engine.runner import run_scan, scan_directory
from backend.app.engine.snippets import char_column, extract_snippet, fingerprint, redact_secrets

EVAL_LINE = "eval(user_code)\n"


def write(root: Path, rel: str, content: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


# --- registry -----------------------------------------------------------------------


def test_registry_contains_python_rules_with_metadata() -> None:
    assert [r.id for r in rules_for_language("python")] == [
        "GEN001", "PY001", "PY002", "PY003", "PY004", "PY005", "PY006",
    ]
    assert [r.id for r in rules_for_language("javascript")] == ["GEN001", "JS001", "JS002", "JS003", "JS004"]
    for rule in all_rules():
        meta = rule.metadata()
        assert all(meta.values()), meta
    assert get_rule("PY002").cwe == "CWE-89"
    assert get_rule("NOPE999") is None


# --- runner robustness ---------------------------------------------------------------------


def test_bad_files_are_skipped_with_reason_and_scan_continues(tmp_path) -> None:
    write(tmp_path, "good.py", EVAL_LINE)
    write(tmp_path, "broken.py", "def oops(:\n")
    write(tmp_path, "latin1.py", b"name = '\xe9'\n")
    write(tmp_path, "nul.py", "x = 1\x00\n")
    write(tmp_path, "app.js", "const x = 1;\n")
    write(tmp_path, "broken.js", "function ( {\n")
    write(tmp_path, "README.md", "# readme\n")
    write(tmp_path, "image.png", b"\x89PNG")

    result = run_scan(tmp_path, None)

    assert [(f.file_path, f.rule_id) for f in result.findings] == [("good.py", "PY001")]
    assert {(s.path, s.reason) for s in result.skipped} == {
        ("broken.py", "syntax_error"),
        ("latin1.py", "not_utf8"),
        ("nul.py", "binary"),
        ("broken.js", "syntax_error"),
    }
    assert result.files_scanned == 2  # good.py, app.js
    assert result.files_ignored == 2  # README.md, image.png


def test_nested_paths_are_relative_posix_and_sorted(tmp_path) -> None:
    write(tmp_path, "pkg/sub/b.py", EVAL_LINE)
    write(tmp_path, "pkg/a.py", EVAL_LINE)
    findings = scan_directory(tmp_path, None)
    assert [f.file_path for f in findings] == ["pkg/a.py", "pkg/sub/b.py"]


def test_symlinks_are_not_followed(tmp_path) -> None:
    outside = tmp_path / "outside"
    write(outside, "secret.py", EVAL_LINE)
    root = tmp_path / "root"
    root.mkdir()
    try:
        os.symlink(outside / "secret.py", root / "link.py")
        os.symlink(outside, root / "linkdir", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks is not permitted on this machine")
    result = run_scan(root, None)
    assert result.findings == []
    assert ("link.py", "symlink") in {(s.path, s.reason) for s in result.skipped}


def test_crashing_rule_is_recorded_not_raised(tmp_path, monkeypatch) -> None:
    write(tmp_path, "a.py", EVAL_LINE + "import os\nos.system('ls ' + x)\n")
    rule = get_rule("PY001")

    def boom(*args, **kwargs):
        raise RuntimeError("rule bug")

    monkeypatch.setattr(rule, "check", boom)
    result = run_scan(tmp_path, None)
    assert [f.rule_id for f in result.findings] == ["PY003"]
    assert ("a.py", "rule_error:PY001") in {(s.path, s.reason) for s in result.skipped}


def test_scan_path_must_be_a_directory(tmp_path) -> None:
    with pytest.raises(ValueError):
        run_scan(tmp_path / "missing", None)


def test_scanning_does_not_execute_code(tmp_path) -> None:
    marker = tmp_path / "executed.txt"
    write(tmp_path, "evil.py", f"open({str(marker)!r}, 'w').write('x')\neval(x)\n")
    scan_directory(tmp_path, None)
    assert not marker.exists()


# --- rule config -------------------------------------------------------------------------


def test_disabled_rule_produces_nothing(tmp_path) -> None:
    write(tmp_path, "a.py", EVAL_LINE)
    assert scan_directory(tmp_path, {"rules": {"PY001": {"enabled": False}}}) == []


def test_severity_override(tmp_path) -> None:
    write(tmp_path, "a.py", EVAL_LINE)
    [finding] = scan_directory(tmp_path, {"rules": {"PY001": {"enabled": True, "severity": "low"}}})
    assert finding.severity == "low"


def test_min_confidence_filters_findings(tmp_path) -> None:
    write(tmp_path, "a.py", "import subprocess\nsubprocess.run('ls', shell=True)\neval(user_code)\n")
    assert len(scan_directory(tmp_path, {"min_confidence": "low"})) == 2
    assert [f.rule_id for f in scan_directory(tmp_path, {"min_confidence": "medium"})] == ["PY001"]


@pytest.mark.parametrize(
    "config",
    [{"min_confidence": "very"}, {"rules": {"PY001": {"severity": "urgent"}}}],
)
def test_invalid_config_fails_closed(tmp_path, config) -> None:
    write(tmp_path, "a.py", EVAL_LINE)
    with pytest.raises(ValueError):
        scan_directory(tmp_path, config)


# --- snippets and redaction ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ('password = "S3cr3t-Value!"', "S3cr3t-Value!"),
        ("API_KEY='abcd1234efgh5678'", "abcd1234efgh5678"),
        ('{"client_secret": "topsecretvalue"}', "topsecretvalue"),
        ('conn = "postgres://admin:hunter22@db:5432/app"', "hunter22"),
        ("token = ghp_" + "a" * 36, "ghp_" + "a" * 36),
        ('aws = "AKIA' + "B" * 16 + '"', "AKIA" + "B" * 16),
        ('blob = "' + "Zx9" * 15 + '"', "Zx9" * 15),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "MIIEow"),
    ],
)
def test_redact_secrets(text, secret) -> None:
    redacted = redact_secrets(text)
    assert secret not in redacted
    assert "REDACTED" in redacted


def test_redaction_keeps_ordinary_code() -> None:
    code = 'cur.execute("SELECT * FROM users WHERE id = " + user_id)'
    assert redact_secrets(code) == code


def test_snippet_is_redacted_and_capped(tmp_path) -> None:
    long_tail = " + x" * 80
    write(tmp_path, "a.py", f'eval("password = \'hunter2-secret\'"{long_tail})\n')
    [finding] = scan_directory(tmp_path, None)
    assert "hunter2-secret" not in finding.snippet
    assert len(finding.snippet) <= 200
    assert finding.snippet.endswith("...")


def test_extract_snippet_multiline_and_bounds() -> None:
    lines = ["a(", "    b,", "    c)", "d"]
    assert extract_snippet(lines, 1, 3) == "a(\nb,\nc)"
    assert extract_snippet(lines, 4, 99) == "d"


def test_column_is_character_based(tmp_path) -> None:
    write(tmp_path, "a.py", 'x = "ü"; eval(user_code)\n')
    [finding] = scan_directory(tmp_path, None)
    assert finding.column == 'x = "ü"; '.__len__()
    assert char_column("ü x", 3) == 2


# --- fingerprints ------------------------------------------------------------------------------


def test_fingerprint_stable_when_code_moves(tmp_path) -> None:
    write(tmp_path, "a.py", EVAL_LINE)
    [before] = scan_directory(tmp_path, None)
    write(tmp_path, "a.py", "import os\n\nif True:\n    " + EVAL_LINE)  # moved down and indented
    [after] = scan_directory(tmp_path, None)
    assert after.line == 4
    assert after.fingerprint == before.fingerprint


def test_fingerprint_differs_by_file_rule_and_duplicates(tmp_path) -> None:
    write(tmp_path, "a.py", EVAL_LINE + EVAL_LINE)
    write(tmp_path, "b.py", EVAL_LINE)
    findings = scan_directory(tmp_path, None)
    assert len({f.fingerprint for f in findings}) == 3
    assert fingerprint("PY001", "a.py", "eval(x)") != fingerprint("PY002", "a.py", "eval(x)")
    assert fingerprint("PY001", "a.py", "eval(x)") == fingerprint("PY001", "a.py", "  eval(x) ")


def test_fingerprints_identical_across_rescans(tmp_path) -> None:
    write(tmp_path, "a.py", EVAL_LINE + "import os\nos.system('rm ' + f)\n")
    first = [f.fingerprint for f in scan_directory(tmp_path, None)]
    second = [f.fingerprint for f in scan_directory(tmp_path, None)]
    assert first == second
