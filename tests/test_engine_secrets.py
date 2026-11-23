"""GEN001 heuristics: names, entropy, placeholders and other look-alikes."""
from __future__ import annotations

import pytest

from backend.app.engine.rules.secret_rules import assess, name_strength, shannon_entropy

RANDOM = "q8Z3vR7wK2pX9mL4tN6yB1cD"  # made up for tests, not a real credential


def test_shannon_entropy() -> None:
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    assert shannon_entropy(RANDOM) > 4.0


@pytest.mark.parametrize(
    ("name", "strength"),
    [
        ("password", "strong"), ("DB_PASSWORD", "strong"), ("secretToken", "strong"), ("apiKey", "strong"),
        ("API_KEY", "strong"), ("privateKey", "strong"), ("client_secret", "strong"), ("authToken", "strong"),
        ("key", "weak"), ("cacheKey", "weak"), ("auth", "weak"), ("api", "weak"),
        ("monkey", None), ("keyboard", None), ("username", None), ("tokenizerVersion", None),
    ],
)
def test_name_strength(name, strength) -> None:
    assert name_strength(name) == strength


@pytest.mark.parametrize(
    ("name", "value", "reason"),
    [
        ("password", "short1A", "too short"),
        ("password", "changeme-changeme-123", "placeholder"),
        ("token", "xxxxxxxxxxxxxxxxxxxx", "placeholder"),
        ("secret", "<your-secret-value-here>", "placeholder"),
        ("token", "${GITHUB_TOKEN_VALUE_123}", "placeholder"),
        ("password", "example-password-2024", "placeholder"),
        ("api_url", "https://api.example.com/v1/items", "url"),
        ("token_re", "[A-Za-z0-9]{32,64}", "regex characters"),
        ("password_hint", "Use at least twelve characters", "spaces"),
        ("password", "aaaaaaaabbbbbbbbcccc", "low entropy"),
        ("password", "abcdefghijklmnopqrst", "one character class"),
        ("cacheKey", "userProfileSettingsCache", "weak name needs digits"),
        ("username", RANDOM, "not a secret name"),
    ],
)
def test_not_reported(name, value, reason) -> None:
    assert assess(name, value) is None, reason


def test_url_with_credentials_is_reported() -> None:
    evidence = assess("database_url", "postgres://app:Xk9pQ2zWm5Tr0ub4@db/main")
    assert evidence is None  # "database_url" is not a secret name ...
    evidence = assess("db_password_url", "postgres://app:Xk9pQ2zWm5Tr0ub4@db/main")
    assert evidence is not None  # ... but with a secret name the credentials make it reportable


def test_strong_name_high_entropy_is_high_confidence() -> None:
    evidence = assess("API_KEY", RANDOM)
    assert evidence["confidence"] == "high"
    assert evidence["length"] == len(RANDOM) and evidence["entropy"] > 4.0
    assert RANDOM not in repr(evidence)


def test_weak_name_is_medium_confidence() -> None:
    evidence = assess("signingKey", "9fK2mQ7xL4pR8tV1zW6nB3cJ")
    assert evidence is not None and evidence["confidence"] == "medium"
