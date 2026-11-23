"""FR-3 scoring: confidence from how an argument was built, severity from the rule config,
and the min_confidence filter.

Confidence rules (contract, CLAUDE.md "Rules"):
    string literal                                                 -> low
    variable / attribute / index / call result / other expression  -> medium
    built by concatenation, %-format, .format, f-string, template
    literal or join, OR containing request / user input / argv     -> high
Every finding records which rule applied in `evidence["arg_kind"]` and a human-readable
`evidence["confidence_reason"]`, so a score can always be explained.

Severity: the rule's default, unless the active rule config overrides it.
min_confidence: findings below it are dropped (config default "low" keeps everything).
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, TypeVar

SEVERITIES = ("critical", "high", "medium", "low")
CONFIDENCES = ("high", "medium", "low")

_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# Ways of building a string from parts: any of them can smuggle attacker data into the result.
DYNAMIC_KINDS = frozenset({"concatenation", "f-string", "template", "format", "percent_format", "join"})

KIND_REASONS = {
    "literal": "argument is a string literal",
    "f-string": "argument is built with an f-string",
    "template": "argument is built with a template literal",
    "concatenation": "argument is built by string concatenation",
    "format": "argument is built with str.format()",
    "percent_format": "argument is built with %-formatting",
    "join": "argument is built with join()",
    "untrusted_input": "argument comes from request data, user input or command-line arguments",
    "variable": "argument is a variable",
    "attribute": "argument is an attribute value",
    "subscript": "argument is an indexed value",
    "call_result": "argument is the result of a function call",
    "expression": "argument is a computed expression",
    "missing": "argument could not be identified",
}

_DESCRIPTIONS = {
    "literal": "a string literal",
    "f-string": "a string built with an f-string",
    "template": "a string built with a template literal",
    "concatenation": "a string built by concatenation",
    "format": "a string built with str.format()",
    "percent_format": "a string built with %-formatting",
    "join": "a string built with join()",
}


def confidence_rank(confidence: str) -> int:
    return _CONFIDENCE_RANK[confidence]


def severity_rank(severity: str) -> int:
    return _SEVERITY_RANK[severity]


def confidence_for_kind(kind: str, untrusted_source: str | None = None) -> str:
    """The contract's confidence rule for an argument of the given kind."""
    if kind not in KIND_REASONS:
        raise ValueError(f"unknown argument kind: {kind}")
    if untrusted_source or kind in DYNAMIC_KINDS or kind == "untrusted_input":
        return "high"
    if kind == "literal":
        return "low"
    return "medium"


def cap_confidence(confidence: str, maximum: str) -> str:
    """Lower `confidence` to `maximum` if it is above it."""
    return confidence if confidence_rank(confidence) <= confidence_rank(maximum) else maximum


def effective_severity(default: str, override: str | None) -> str:
    """Severity after applying a rule-config override (validated)."""
    severity = override or default
    if severity not in _SEVERITY_RANK:
        raise ValueError(f"invalid severity: {severity!r}")
    return severity


def meets_min_confidence(confidence: str, min_confidence: str) -> bool:
    return confidence_rank(confidence) >= confidence_rank(min_confidence)


T = TypeVar("T")


def filter_by_min_confidence(findings: Iterable[T], min_confidence: str) -> list[T]:
    """Keep findings (anything with a `.confidence`) at or above `min_confidence`."""
    if min_confidence not in _CONFIDENCE_RANK:
        raise ValueError(f"invalid min_confidence: {min_confidence!r}")
    return [f for f in findings if meets_min_confidence(f.confidence, min_confidence)]  # type: ignore[attr-defined]


@dataclass(frozen=True)
class ArgInfo:
    """How one argument was built, with the resulting confidence. Shared by Python and JS rules."""

    kind: str
    confidence: str
    text: str  # short, redacted source text of the argument (or of what a traced variable holds)
    source: str | None = None  # untrusted origin, e.g. "request.args", "req.query", "sys.argv"
    via_variable: str | None = None
    assigned_line: int | None = None

    @classmethod
    def of(cls, kind: str, text: str, source: str | None = None, via_variable: str | None = None,
           assigned_line: int | None = None) -> ArgInfo:
        if source and kind not in DYNAMIC_KINDS:
            kind = "untrusted_input"
        return cls(kind, confidence_for_kind(kind, source), text, source, via_variable, assigned_line)

    @property
    def is_dynamic(self) -> bool:
        return self.kind in DYNAMIC_KINDS

    def reason(self) -> str:
        reason = KIND_REASONS[self.kind]
        if self.via_variable:
            reason += f" (via variable `{self.via_variable}` assigned on line {self.assigned_line})"
        if self.source and self.kind != "untrusted_input":
            reason += f"; it includes data from {self.source}"
        return reason

    def evidence(self) -> dict[str, Any]:
        evidence: dict[str, Any] = {"arg_kind": self.kind, "confidence_reason": self.reason()}
        if self.source:
            evidence["source"] = self.source
        if self.via_variable:
            evidence["via_variable"] = self.via_variable
            evidence["assigned_line"] = self.assigned_line
        return evidence

    def describe(self) -> str:
        """Human-readable phrase for finding messages."""
        if self.kind == "untrusted_input":
            text = f"data from {self.source}"
        elif self.kind in _DESCRIPTIONS:
            text = _DESCRIPTIONS[self.kind]
        elif self.kind == "variable" and not self.via_variable:
            text = f"the variable `{self.text}`"
        else:
            text = f"the expression `{self.text}`"
        if self.via_variable and self.kind != "variable":
            text = f"`{self.via_variable}`, which holds {text}"
        if self.source and self.kind != "untrusted_input":
            text += f" containing {self.source}"
        return text
