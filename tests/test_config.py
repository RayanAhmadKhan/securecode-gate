"""Config tests: defaults match the contract and bad values fail closed."""
from __future__ import annotations

import pytest

from backend.app.config import PROJECT_ROOT, load_settings


def test_defaults_match_contract() -> None:
    s = load_settings({})
    assert s.max_zip_bytes == 10 * 1024 * 1024
    assert s.max_uncompressed_bytes == 50 * 1024 * 1024
    assert s.max_zip_entries == 2000
    assert s.max_compression_ratio == 100
    assert s.session_idle_minutes == 30
    assert s.session_absolute_hours == 8
    assert s.lockout_threshold == 5
    assert s.lockout_minutes == 15
    assert s.login_rate_limit_per_minute == 5
    assert s.scan_rate_limit_per_minute == 10


def test_env_overrides_and_relative_paths() -> None:
    s = load_settings({"SCG_MAX_ZIP_ENTRIES": "50", "SCG_DB_PATH": "x/y.db"})
    assert s.max_zip_entries == 50
    assert s.db_path == PROJECT_ROOT / "x" / "y.db"


@pytest.mark.parametrize("value", ["abc", "0", "-5"])
def test_invalid_limits_fail_at_startup(value: str) -> None:
    with pytest.raises(ValueError, match="SCG_MAX_ZIP_BYTES"):
        load_settings({"SCG_MAX_ZIP_BYTES": value})


def test_invalid_cookie_secure_rejected() -> None:
    with pytest.raises(ValueError):
        load_settings({"SCG_COOKIE_SECURE": "maybe"})


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("localhost:8000", False),
        ("127.0.0.1:8000", False),
        ("[::1]:8000", False),
        ("scg.example.edu", True),
        ("scg.example.edu:443", True),
        (None, True),
    ],
)
def test_cookie_secure_auto(host: str | None, expected: bool) -> None:
    assert load_settings({}).cookie_secure_for_host(host) is expected


def test_cookie_secure_forced() -> None:
    assert load_settings({"SCG_COOKIE_SECURE": "true"}).cookie_secure_for_host("localhost") is True
