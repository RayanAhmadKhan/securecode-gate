"""Rule configuration: the default config and strict validation of config JSON (Pydantic).

Format (contract): {"version": int, "min_confidence": "low|medium|high",
                    "rules": {"PY001": {"enabled": true, "severity": "critical"}, ...}}

Security decisions:
- Unknown keys are rejected (`extra="forbid"`), so a typo like "enable" can't silently leave
  a rule on or off.
- `enabled` must be a real boolean (no "yes"/1), and severities/confidences come from fixed sets.
- Unknown rule ids are rejected when an admin saves a config. The engine itself tolerates them,
  so an old stored config still works after a rule is removed.
- Error messages name the failing fields only; submitted values are never echoed.
"""
from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError

from backend.app.engine.rules import Rule, all_rules

Severity = Literal["critical", "high", "medium", "low"]
Confidence = Literal["high", "medium", "low"]
MAX_RULE_ENTRIES = 200


class RuleConfigError(ValueError):
    """The config is not valid. The message lists the problems without the submitted values."""


class RuleSetting(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: StrictBool = True
    severity: Severity | None = None  # None -> the rule's default severity


class RuleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int | None = Field(default=None, ge=1)
    min_confidence: Confidence = "low"
    rules: dict[str, RuleSetting] = Field(default_factory=dict, max_length=MAX_RULE_ENTRIES)

    def setting_for(self, rule: Rule) -> tuple[bool, str]:
        """(enabled, severity) for a rule; rules missing from the config use their defaults."""
        setting = self.rules.get(rule.id)
        if setting is None:
            return True, rule.default_severity
        return setting.enabled, setting.severity or rule.default_severity

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


def default_config() -> dict[str, Any]:
    """Version 1: every registered rule enabled at its default severity, all confidences shown."""
    return {
        "version": 1,
        "min_confidence": "low",
        "rules": {rule.id: {"enabled": True, "severity": rule.default_severity} for rule in all_rules()},
    }


def _describe(error: ValidationError) -> str:
    problems = []
    for item in error.errors():
        location = ".".join(str(part) for part in item.get("loc", ())) or "config"
        problems.append(f"{location}: {item.get('type', 'invalid')}")
    return "invalid rule config: " + "; ".join(sorted(set(problems)))


def load_rule_config(data: Any, *, allow_unknown_rules: bool = False) -> RuleConfig:
    """Parse and validate a config given as a dict or JSON text. Raises RuleConfigError."""
    if data is None:
        data = {}
    if isinstance(data, (str, bytes, bytearray)):
        try:
            data = json.loads(data)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise RuleConfigError("invalid rule config: not valid JSON") from None
    if not isinstance(data, dict):
        raise RuleConfigError("invalid rule config: must be a JSON object")
    try:
        config = RuleConfig.model_validate(data)
    except ValidationError as exc:
        raise RuleConfigError(_describe(exc)) from None
    if not allow_unknown_rules:
        known = {rule.id for rule in all_rules()}
        unknown = sorted(set(config.rules) - known)
        if unknown:
            raise RuleConfigError(f"invalid rule config: unknown rule ids {unknown}")
    return config
