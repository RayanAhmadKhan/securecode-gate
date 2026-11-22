"""Password hashing with bcrypt.

Security decisions:
- bcrypt salts each hash and is deliberately slow (cost factor BCRYPT_ROUNDS).
- bcrypt only uses the first 72 bytes; longer passwords are rejected instead of silently truncated.
- `verify_password_or_dummy` does the same bcrypt work when the user does not exist, so response
  time does not reveal which usernames exist.
"""
from __future__ import annotations

import bcrypt

BCRYPT_ROUNDS = 12  # tests lower this for speed
MAX_PASSWORD_BYTES = 72
MIN_PASSWORD_LENGTH = 12

_dummy_hash: bytes | None = None


def hash_password(password: str) -> str:
    raw = password.encode("utf-8")
    if len(raw) > MAX_PASSWORD_BYTES:
        raise ValueError("password is longer than 72 bytes")
    return bcrypt.hashpw(raw, bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    raw = password.encode("utf-8")
    if len(raw) > MAX_PASSWORD_BYTES:
        return False  # we never store such a hash, so it cannot match
    try:
        return bcrypt.checkpw(raw, password_hash.encode("ascii"))
    except ValueError:
        return False  # malformed hash in the DB: fail closed


def verify_password_or_dummy(password: str, password_hash: str | None) -> bool:
    """Check `password`; when there is no user (hash is None) burn the same CPU time and fail."""
    global _dummy_hash
    if password_hash is None:
        if _dummy_hash is None:
            _dummy_hash = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt(rounds=BCRYPT_ROUNDS))
        bcrypt.checkpw(password.encode("utf-8")[:MAX_PASSWORD_BYTES], _dummy_hash)
        return False
    return verify_password(password, password_hash)


def check_password_policy(password: str) -> None:
    """Raise ValueError if a NEW password is unacceptable (used when creating users)."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise ValueError("password must be at most 72 bytes")
