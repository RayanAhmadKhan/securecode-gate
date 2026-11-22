"""Severity and confidence vocabularies and ordering.

Currently minimal (levels + min_confidence filter); the full FR-3 scoring logic goes here.
"""
from __future__ import annotations

SEVERITIES = ("critical", "high", "medium", "low")
CONFIDENCES = ("high", "medium", "low")

_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def confidence_rank(confidence: str) -> int:
    return _CONFIDENCE_RANK[confidence]


def severity_rank(severity: str) -> int:
    return _SEVERITY_RANK[severity]


def meets_min_confidence(confidence: str, min_confidence: str) -> bool:
    return confidence_rank(confidence) >= confidence_rank(min_confidence)
