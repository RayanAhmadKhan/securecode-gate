"""Rule base class and the per-match result a rule returns.

A rule only says WHERE and WHY (line, confidence, evidence). The runner turns matches into
`Finding`s: it adds the snippet (redacted), the configured severity and the fingerprint, so
every rule gets those security-relevant steps identically.
"""
from __future__ import annotations

import ast
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, ClassVar


@dataclass(frozen=True)
class RuleMatch:
    line: int  # 1-based
    byte_column: int  # 0-based byte offset (ast and tree-sitter both report bytes)
    end_line: int
    confidence: str  # "high" | "medium" | "low"
    message: str  # specific: what was found and why it is dangerous
    evidence: dict[str, Any] = field(default_factory=dict)
    # Exact strings the runner must blank out of the snippet (e.g. a hardcoded secret's value),
    # in addition to the regex-based redaction applied to every snippet. Never stored.
    sensitive_values: tuple[str, ...] = ()

    @classmethod
    def at_node(cls, node: ast.AST, **kwargs: Any) -> RuleMatch:
        """Position from a Python `ast` node."""
        line = node.lineno  # type: ignore[attr-defined]
        end_line = getattr(node, "end_lineno", None) or line
        return cls(line=line, byte_column=node.col_offset, end_line=end_line, **kwargs)  # type: ignore[attr-defined]

    @classmethod
    def at_ts_node(cls, node: Any, **kwargs: Any) -> RuleMatch:
        """Position from a tree-sitter node (0-based rows, byte columns)."""
        return cls(
            line=node.start_point.row + 1,
            byte_column=node.start_point.column,
            end_line=node.end_point.row + 1,
            **kwargs,
        )


class Rule(ABC):
    """Base class for every detection rule. Subclasses set the metadata and implement `check`."""

    id: ClassVar[str]
    name: ClassVar[str]
    version: ClassVar[str]
    language: ClassVar[str]  # "python" | "javascript" | "any" (runs on every supported language)
    default_severity: ClassVar[str]  # "critical" | "high" | "medium" | "low"
    cwe: ClassVar[str]
    description: ClassVar[str]
    recommendation: ClassVar[str]

    @abstractmethod
    def check(self, tree: Any, source: str, path: str) -> Iterable[RuleMatch]:
        """Yield matches for one parsed file.

        `tree` is an `ast.Module` (python) or a tree-sitter `Tree` (javascript); `source` is the
        decoded file text; `path` is the POSIX path relative to the scan root. Must not do I/O.
        """

    def metadata(self) -> dict[str, str]:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "language": self.language,
            "default_severity": self.default_severity,
            "cwe": self.cwe,
            "description": self.description,
            "recommendation": self.recommendation,
        }
