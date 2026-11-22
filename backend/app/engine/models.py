"""Engine output model. Field list is the contract in docs/contracts.md — keep them in sync."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class Finding:
    rule_id: str          # e.g. "PY001"
    rule_name: str        # e.g. "Use of eval/exec"
    rule_version: str     # e.g. "1.0"
    language: str         # "python" | "javascript"
    file_path: str        # relative path inside the upload, POSIX style
    line: int             # 1-based
    column: int           # 0-based
    end_line: int
    snippet: str          # the offending line(s), max 200 chars, secrets REDACTED
    severity: str         # "critical" | "high" | "medium" | "low"
    confidence: str       # "high" | "medium" | "low"
    message: str          # WHY this was flagged, specific (not just "unsafe")
    recommendation: str   # how to fix
    cwe: str              # e.g. "CWE-95"
    evidence: dict        # e.g. {"call": "eval", "arg_kind": "variable"} — reasons used for scoring
    fingerprint: str      # sha256(rule_id + file_path + normalized snippet) — stable across rescans

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
