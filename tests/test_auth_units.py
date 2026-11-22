"""Unit tests for passwords, sessions and the rate limiter (no HTTP)."""
from __future__ import annotations

import dataclasses
import sqlite3
from datetime import timedelta

import pytest

from backend.app.auth import passwords
from backend.app.auth.rate_limit import SlidingWindowRateLimiter
from backend.app.auth.sessions import (
    create_session,
    csrf_matches,
    destroy_session,
    hash_token,
    resolve_session,
)
from backend.app.db import sessions_repo, users_repo
from backend.app.db.timeutil import utcnow

# --- passwords ---------------------------------------------------------------


def test_hash_and_verify() -> None:
    h = passwords.hash_password("correct horse battery")
    assert h.startswith("$2")
    assert "correct horse" not in h
    assert passwords.verify_password("correct horse battery", h)
    assert not passwords.verify_password("wrong", h)


def test_same_password_gets_different_salts() -> None:
    assert passwords.hash_password("same-password-123") != passwords.hash_password("same-password-123")


def test_overlong_password_rejected_not_truncated() -> None:
    with pytest.raises(ValueError):
        passwords.hash_password("x" * 73)
    h = passwords.hash_password("x" * 72)
    assert not passwords.verify_password("x" * 72 + "extra", h)


def test_malformed_hash_fails_closed() -> None:
    assert not passwords.verify_password("anything", "not-a-bcrypt-hash")


def test_dummy_verification_always_fails() -> None:
    assert passwords.verify_password_or_dummy("anything", None) is False


@pytest.mark.parametrize("bad", ["short", "x" * 73])
def test_password_policy(bad: str) -> None:
    with pytest.raises(ValueError):
        passwords.check_password_policy(bad)
    passwords.check_password_policy("long-enough-password")


# --- rate limiter -------------------------------------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_rate_limiter_sliding_window() -> None:
    clock = FakeClock()
    limiter = SlidingWindowRateLimiter(3, 60, clock=clock)
    assert [limiter.hit("k")[0] for _ in range(3)] == [True, True, True]
    allowed, retry_after = limiter.hit("k")
    assert not allowed and 1 <= retry_after <= 60
    assert limiter.hit("other")[0]  # keys are independent
    clock.t += 30
    assert not limiter.hit("k")[0]  # still inside the window
    clock.t += 31
    assert limiter.hit("k")[0]  # oldest hits slid out


def test_rate_limiter_reset() -> None:
    limiter = SlidingWindowRateLimiter(1, 60, clock=FakeClock())
    limiter.hit("k")
    assert not limiter.hit("k")[0]
    limiter.reset("k")
    assert limiter.hit("k")[0]


def test_rate_limiter_rejects_bad_config() -> None:
    with pytest.raises(ValueError):
        SlidingWindowRateLimiter(0, 60)


# --- sessions -------------------------------------------------------------------


@pytest.fixture
def user(db: sqlite3.Connection):
    return users_repo.create_user(db, "sam", "hash", "analyst")


def test_session_stores_only_token_hash(db, settings, user) -> None:
    token, csrf = create_session(db, user, settings)
    assert len(token) >= 43 and len(csrf) >= 43
    ids = [r["id"] for r in db.execute("SELECT id FROM sessions")]
    assert ids == [hash_token(token)]
    assert token not in ids


def test_session_resolves_and_slides_idle_expiry(db, settings, user) -> None:
    now = utcnow()
    token, _ = create_session(db, user, settings, now=now)
    later = now + timedelta(minutes=20)
    session = resolve_session(db, token, settings, now=later)
    assert session is not None and session.user.id == user.id
    assert session.expires_at == later + timedelta(minutes=settings.session_idle_minutes)


def test_session_idle_timeout(db, settings, user) -> None:
    now = utcnow()
    token, _ = create_session(db, user, settings, now=now)
    assert resolve_session(db, token, settings, now=now + timedelta(minutes=31)) is None
    assert sessions_repo.get(db, hash_token(token)) is None  # expired row removed


def test_session_absolute_timeout_despite_activity(db, settings, user) -> None:
    now = utcnow()
    token, _ = create_session(db, user, settings, now=now)
    t = now
    for _ in range(16):  # active every 29 minutes for ~7.7 hours
        t += timedelta(minutes=29)
        assert resolve_session(db, token, settings, now=t) is not None
    assert resolve_session(db, token, settings, now=now + timedelta(hours=8)) is None


def test_session_rejects_unknown_and_oversized_tokens(db, settings) -> None:
    assert resolve_session(db, None, settings) is None
    assert resolve_session(db, "nope", settings) is None
    assert resolve_session(db, "x" * 10_000, settings) is None


def test_destroy_session(db, settings, user) -> None:
    token, _ = create_session(db, user, settings)
    destroy_session(db, token)
    assert resolve_session(db, token, settings) is None


def test_csrf_matches(db, settings, user) -> None:
    token, csrf = create_session(db, user, settings)
    session = resolve_session(db, token, settings)
    assert csrf_matches(session, csrf)
    assert not csrf_matches(session, None)
    assert not csrf_matches(session, "")
    assert not csrf_matches(session, csrf + "x")


def test_settings_change_idle_window(db, settings, user) -> None:
    short = dataclasses.replace(settings, session_idle_minutes=1)
    now = utcnow()
    token, _ = create_session(db, user, short, now=now)
    assert resolve_session(db, token, short, now=now + timedelta(minutes=2)) is None
