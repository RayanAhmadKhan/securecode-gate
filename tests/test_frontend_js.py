"""Runs the JavaScript behaviour tests in tests/js/*.test.mjs with Node's built-in test runner.

Skipped when Node is not installed (GitHub's ubuntu runners have it).
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
JS_TESTS = sorted((ROOT / "tests" / "js").glob("*.test.mjs"))


def test_js_test_files_exist() -> None:
    assert {p.name for p in JS_TESTS} >= {"api.test.mjs", "upload-check.test.mjs", "scan-view.test.mjs"}


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
@pytest.mark.parametrize("test_file", JS_TESTS, ids=lambda p: p.name)
def test_js_behaviour(test_file: Path) -> None:
    node = shutil.which("node")
    # Argument list, no shell: nothing here is interpreted by a shell. Node 24 needs file paths,
    # not a bare directory, for --test.
    result = subprocess.run(
        [node, "--test", str(test_file)],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stdout + result.stderr
