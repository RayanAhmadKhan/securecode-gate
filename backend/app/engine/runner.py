"""Engine entry point (Member B implements)."""
from __future__ import annotations

from pathlib import Path

from backend.app.engine.models import Finding


def scan_directory(path: Path | str, rule_config: dict) -> list[Finding]:
    """Scan an already-extracted, already-validated directory and return its findings.

    Must stay pure: it reads files under `path` only, never executes them, never
    touches the DB or network. Files that fail to parse are skipped, never crash the scan.
    Skeleton: returns no findings until the rules are implemented.
    """
    return []
