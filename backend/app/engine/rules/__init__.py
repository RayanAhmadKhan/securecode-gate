"""Detection rules (PY00x, JS00x, GEN001).

Importing this package registers every rule. Add a new rule module to the import list below.
"""
from backend.app.engine.rules.base import Rule, RuleMatch
from backend.app.engine.rules.registry import all_rules, get_rule, register, rules_for_language
from backend.app.engine.rules import python_rules  # noqa: E402,F401  (registers PY rules)

__all__ = ["Rule", "RuleMatch", "all_rules", "get_rule", "register", "rules_for_language"]
