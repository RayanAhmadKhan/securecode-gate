"""Runs the JavaScript behaviour tests in tests/js/ with Node's built-in test runner.

Skipped when Node is not installed (GitHub's ubuntu runners have it).
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_api_js_behaviour() -> None:
    node = shutil.which("node")
    # Argument list, no shell: nothing here is interpreted by a shell.
    result = subprocess.run(
        [node, "--test", str(ROOT / "tests" / "js" / "api.test.mjs")],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stdout + result.stderr
