"""Rule registry. Rules register themselves with `@register`; metadata is validated at import."""
from __future__ import annotations

import re

from backend.app.engine.rules.base import Rule
from backend.app.engine.scoring import SEVERITIES

LANGUAGES = ("python", "javascript")
RULE_LANGUAGES = LANGUAGES + ("any",)  # "any": e.g. GEN001 hardcoded secrets
_ID_RE = re.compile(r"^[A-Z]{2,4}\d{3}$")
_CWE_RE = re.compile(r"^CWE-\d+$")

_RULES: dict[str, Rule] = {}


def register(cls: type[Rule]) -> type[Rule]:
    rule = cls()
    problems = []
    if not _ID_RE.match(getattr(cls, "id", "")):
        problems.append("id")
    if getattr(cls, "language", None) not in RULE_LANGUAGES:
        problems.append("language")
    if getattr(cls, "default_severity", None) not in SEVERITIES:
        problems.append("default_severity")
    if not _CWE_RE.match(getattr(cls, "cwe", "")):
        problems.append("cwe")
    for attr in ("name", "version", "description", "recommendation"):
        if not getattr(cls, attr, ""):
            problems.append(attr)
    if problems:
        raise ValueError(f"rule {cls.__name__} has invalid metadata: {', '.join(problems)}")
    if cls.id in _RULES:
        raise ValueError(f"duplicate rule id {cls.id}")
    _RULES[cls.id] = rule
    return cls


def all_rules() -> list[Rule]:
    return [_RULES[k] for k in sorted(_RULES)]


def rules_for_language(language: str) -> list[Rule]:
    """Rules that run on files of `language`, including language-independent ("any") rules."""
    return [r for r in all_rules() if r.language in (language, "any")]


def get_rule(rule_id: str) -> Rule | None:
    return _RULES.get(rule_id)
