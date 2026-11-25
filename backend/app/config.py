"""Application settings, read once from the environment (and `.env` via python-dotenv).

Security decisions:
- Every limit has a safe default, so a missing `.env` never disables a protection.
- Invalid values (non-numbers, zero, negatives) fail at startup instead of silently
  falling back, so a typo cannot quietly turn a limit off.
- Settings are an immutable dataclass passed to `create_app`, so tests can use their own
  temp DB without touching global state.
"""
from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = PROJECT_ROOT / "frontend"

SESSION_COOKIE_NAME = "scg_session"
CSRF_HEADER_NAME = "X-CSRF-Token"
ANALYZED_EXTENSIONS = frozenset({".py", ".js", ".mjs", ".cjs"})
ZIP_MAGIC = b"PK\x03\x04"

MB = 1024 * 1024


@dataclass(frozen=True)
class Settings:
    db_path: Path = PROJECT_ROOT / "data" / "securecode_gate.db"
    upload_tmp_dir: Path = PROJECT_ROOT / "tmp" / "uploads"

    max_zip_bytes: int = 10 * MB
    max_uncompressed_bytes: int = 50 * MB
    max_zip_entries: int = 2000
    max_compression_ratio: int = 100

    session_idle_minutes: int = 30
    session_absolute_hours: int = 8
    lockout_threshold: int = 5
    lockout_minutes: int = 15
    cookie_secure: str = "auto"  # "auto" | "true" | "false"

    login_rate_limit_per_minute: int = 5
    scan_rate_limit_per_minute: int = 10
    export_rate_limit_per_minute: int = 30

    def cookie_secure_for_host(self, host: str | None) -> bool:
        """Whether to set the Secure flag: always, never, or (auto) unless on localhost."""
        if self.cookie_secure == "true":
            return True
        if self.cookie_secure == "false":
            return False
        hostname = (host or "").lower()
        # Strip the port: "[::1]:8000" -> "[::1]", "localhost:8000" -> "localhost".
        hostname = hostname.split("]")[0] + "]" if hostname.startswith("[") else hostname.split(":")[0]
        return hostname not in {"localhost", "127.0.0.1", "[::1]", "testserver"}


def _positive_int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from None
    if value <= 0:
        raise ValueError(f"{name} must be > 0, got {value}")
    return value


def _path(env: Mapping[str, str], name: str, default: Path) -> Path:
    raw = env.get(name)
    if not raw:
        return default
    path = Path(raw)
    return path if path.is_absolute() else PROJECT_ROOT / path


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Build Settings from `env` (defaults to os.environ after loading `.env`)."""
    if env is None:
        load_dotenv(PROJECT_ROOT / ".env")
        env = os.environ
    d = Settings()
    cookie_secure = env.get("SCG_COOKIE_SECURE", d.cookie_secure).strip().lower()
    if cookie_secure not in {"auto", "true", "false"}:
        raise ValueError("SCG_COOKIE_SECURE must be auto, true or false")
    return Settings(
        db_path=_path(env, "SCG_DB_PATH", d.db_path),
        upload_tmp_dir=_path(env, "SCG_UPLOAD_TMP_DIR", d.upload_tmp_dir),
        max_zip_bytes=_positive_int(env, "SCG_MAX_ZIP_BYTES", d.max_zip_bytes),
        max_uncompressed_bytes=_positive_int(env, "SCG_MAX_UNCOMPRESSED_BYTES", d.max_uncompressed_bytes),
        max_zip_entries=_positive_int(env, "SCG_MAX_ZIP_ENTRIES", d.max_zip_entries),
        max_compression_ratio=_positive_int(env, "SCG_MAX_COMPRESSION_RATIO", d.max_compression_ratio),
        session_idle_minutes=_positive_int(env, "SCG_SESSION_IDLE_MINUTES", d.session_idle_minutes),
        session_absolute_hours=_positive_int(env, "SCG_SESSION_ABSOLUTE_HOURS", d.session_absolute_hours),
        lockout_threshold=_positive_int(env, "SCG_LOCKOUT_THRESHOLD", d.lockout_threshold),
        lockout_minutes=_positive_int(env, "SCG_LOCKOUT_MINUTES", d.lockout_minutes),
        cookie_secure=cookie_secure,
        login_rate_limit_per_minute=_positive_int(
            env, "SCG_LOGIN_RATE_LIMIT_PER_MINUTE", d.login_rate_limit_per_minute
        ),
        scan_rate_limit_per_minute=_positive_int(
            env, "SCG_SCAN_RATE_LIMIT_PER_MINUTE", d.scan_rate_limit_per_minute
        ),
        export_rate_limit_per_minute=_positive_int(
            env, "SCG_EXPORT_RATE_LIMIT_PER_MINUTE", d.export_rate_limit_per_minute
        ),
    )
