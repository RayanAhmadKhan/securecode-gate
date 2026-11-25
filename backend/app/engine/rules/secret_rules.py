"""GEN001: hardcoded secrets, for Python and JavaScript.

A finding needs BOTH a secret-looking name and a secret-looking value:
- name: an identifier, attribute, keyword argument, dict/object key or class field whose words
  include password/secret/token/credential (strong), or api/key/auth (weak; e.g. `apiKey`
  counts as strong because "api"+"key" together are).
- value: a plain string literal of at least 16 characters with Shannon entropy >= 3.5 bits/char,
  using at least two character classes (lower/upper/digit/symbol), with no spaces, brackets,
  quotes or backslashes (that rules out sentences, regexes and code), not a URL without
  credentials, and not an obvious placeholder ("changeme", "xxx", "<your-key>", "${VAR}", ...).
  Weak-only names additionally need a digit and entropy >= 4.0.

The secret value is never put in the message or evidence, and the runner blanks it out of the
snippet (`RuleMatch.sensitive_values`).
"""
from __future__ import annotations

import ast
import math
import re
from collections import Counter
from collections.abc import Iterator
from typing import Any

from backend.app.engine import js_analysis, python_analysis
from backend.app.engine.js_analysis import string_value
from backend.app.engine.python_analysis import name_words
from backend.app.engine.rules.base import Rule, RuleMatch
from backend.app.engine.rules.registry import register

MIN_LENGTH = 16
MIN_ENTROPY = 3.5
WEAK_NAME_MIN_ENTROPY = 4.0
HIGH_CONFIDENCE_ENTROPY = 4.0

STRONG_WORDS = frozenset({
    "secret", "token", "password", "passwd", "pwd", "passphrase", "credential", "credentials",
    "apikey", "privatekey", "accesskey",
})
STRONG_PAIRS = (("api", "key"), ("private", "key"), ("access", "key"), ("client", "secret"), ("auth", "token"))
WEAK_WORDS = frozenset({"key", "api", "auth"})

_PLACEHOLDER = re.compile(
    r"change[_-]?me|replace[_-]?me|x{3,}|\*{3,}|\.{3,}|your[_-]|<[^>]*>|\$\{|\{\{|%\(|"
    r"example|dummy|placeholder|sample|redacted|todo|fixme|not[_-]?set|insert[_-]",
    re.IGNORECASE,
)
_NOT_SECRET_CHARS = re.compile(r"[\s()\[\]{}\\|<>\"'`]")
_URL_WITH_CREDENTIALS = re.compile(r"://[^/\s:@]+:[^@\s]+@")


def shannon_entropy(value: str) -> float:
    """Average bits of information per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


def name_strength(name: str) -> str | None:
    words = name_words(name)
    if words & STRONG_WORDS or any(a in words and b in words for a, b in STRONG_PAIRS):
        return "strong"
    if words & WEAK_WORDS:
        return "weak"
    return None


def _char_classes(value: str) -> int:
    return sum((
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in value),
    ))


_ENV_VAR_NAME = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")  # DJANGO_SECRET_KEY: a name, not a value
_WORD_SEGMENTS = re.compile(r"[A-Za-z0-9]+")


def _looks_like_words(value: str) -> bool:
    """`/accounts/password/reset/`, `password-confirmation`, `app.session.token`: lowercase words
    joined by separators. Real secrets contain digits, capitals or random letter runs."""
    segments = _WORD_SEGMENTS.findall(value)
    return len(segments) >= 2 and all(s.isalpha() and s.islower() for s in segments)


def assess(name: str, value: str) -> dict[str, Any] | None:
    """Evidence dict if `name = value` looks like a hardcoded secret, else None."""
    strength = name_strength(name)
    if strength is None or len(value) < MIN_LENGTH:
        return None
    if _NOT_SECRET_CHARS.search(value) or _PLACEHOLDER.search(value):
        return None
    if _ENV_VAR_NAME.match(value) or _looks_like_words(value):
        return None
    if "://" in value and not _URL_WITH_CREDENTIALS.search(value):
        return None
    entropy = shannon_entropy(value)
    if entropy < MIN_ENTROPY or _char_classes(value) < 2:
        return None
    if strength == "weak" and (entropy < WEAK_NAME_MIN_ENTROPY or not any(c.isdigit() for c in value)):
        return None
    confidence = "high" if strength == "strong" and entropy >= HIGH_CONFIDENCE_ENTROPY else "medium"
    return {
        "name": name,
        "name_strength": strength,
        "length": len(value),
        "entropy": round(entropy, 2),
        "confidence": confidence,
        "confidence_reason": (
            f"{strength} secret name and a {len(value)}-character literal with entropy "
            f"{entropy:.2f} bits/char"
        ),
    }


@register
class GEN001HardcodedSecret(Rule):
    id = "GEN001"
    name = "Hardcoded secret"
    version = "1.0"
    language = "any"
    default_severity = "high"
    cwe = "CWE-798"
    description = (
        "A variable, key or argument named like a key/secret/token/password is assigned a "
        "high-entropy string literal."
    )
    recommendation = (
        "Remove the secret from source code and rotate it (it is in version history). Load it at "
        "runtime from an environment variable or a secrets manager."
    )

    def check(self, tree: Any, source: str, path: str) -> Iterator[RuleMatch]:
        if isinstance(tree, ast.Module):
            yield from self._python(tree)
        else:
            yield from self._javascript(tree)

    def _report(self, name: str, value: str, make_match) -> RuleMatch | None:
        evidence = assess(name, value)
        if evidence is None:
            return None
        confidence = evidence.pop("confidence")
        return make_match(
            confidence=confidence,
            message=(
                f"`{name}` is set to a hardcoded {evidence['length']}-character value that looks like "
                f"a secret (entropy {evidence['entropy']:.1f} bits/char); anyone with the code, or its "
                "history, has it."
            ),
            evidence=evidence,
            sensitive_values=(value,),
        )

    def _python(self, tree: ast.Module) -> Iterator[RuleMatch]:
        for node in python_analysis.walk(tree):
            candidates: list[tuple[str, ast.expr, ast.AST]] = []
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    name = _py_target_name(target)
                    if name:
                        candidates.append((name, node.value, node))
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                name = _py_target_name(node.target)
                if name:
                    candidates.append((name, node.value, node))
            elif isinstance(node, ast.Call):
                candidates += [(k.arg, k.value, k) for k in node.keywords if k.arg]
            elif isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        candidates.append((key.value, value, key))
            for name, value, where in candidates:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    match = self._report(name, value.value, lambda **kw: RuleMatch.at_node(where, **kw))
                    if match:
                        yield match

    def _javascript(self, tree: Any) -> Iterator[RuleMatch]:
        ctx = js_analysis.get_context(tree)
        candidates: list[tuple[str, Any, Any]] = []
        for node in ctx.declarators:
            name = node.child_by_field_name("name")
            if name is not None and name.type == "identifier":
                candidates.append((ctx.text(name), node.child_by_field_name("value"), node))
        for node in ctx.assignments:
            if node.type != "assignment_expression":
                continue
            left = node.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                candidates.append((ctx.text(left), node.child_by_field_name("right"), node))
            elif left is not None and left.type == "member_expression":
                prop = left.child_by_field_name("property")
                if prop is not None:
                    candidates.append((ctx.text(prop), node.child_by_field_name("right"), node))
        for node in ctx.pairs:
            key = node.child_by_field_name("key")
            if key is not None:
                key_name = string_value(key) if key.type == "string" else ctx.text(key)
                candidates.append((key_name or "", node.child_by_field_name("value"), node))
        for node in ctx.fields:
            prop = node.child_by_field_name("property")
            if prop is not None:
                candidates.append((ctx.text(prop), node.child_by_field_name("value"), node))

        for name, value_node, where in sorted(candidates, key=lambda c: c[2].start_byte):
            value = string_value(value_node) if value_node is not None else None
            if value is None:
                continue
            match = self._report(name, value, lambda **kw: RuleMatch.at_ts_node(where, **kw))
            if match:
                yield match


def _py_target_name(target: ast.expr) -> str | None:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return None
