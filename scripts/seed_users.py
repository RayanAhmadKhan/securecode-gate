"""Create the initial admin, analyst and viewer accounts.

Usage (from the project root, venv active):
    python scripts/seed_users.py

Passwords come ONLY from the environment / .env:
    SCG_SEED_ADMIN_PASSWORD, SCG_SEED_ANALYST_PASSWORD, SCG_SEED_VIEWER_PASSWORD
Nothing is hardcoded. Each password must be at least 12 characters. Existing users are
left untouched (re-running is safe and never resets a password). Passwords are never printed.
"""
from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # allow `python scripts/seed_users.py`

from dotenv import load_dotenv  # noqa: E402

from backend.app.auth.passwords import check_password_policy, hash_password  # noqa: E402
from backend.app.config import PROJECT_ROOT, Settings, load_settings  # noqa: E402
from backend.app.db import audit_repo, users_repo  # noqa: E402
from backend.app.db.connection import connect, init_db  # noqa: E402

SEED_USERS = (("admin", "admin"), ("analyst", "analyst"), ("viewer", "viewer"))  # (username, role)


def seed_users(settings: Settings, env: Mapping[str, str]) -> dict[str, str]:
    """Create missing seed users. Returns {username: "created" | "exists"}.

    Raises ValueError (before writing anything) if a required password is missing or too weak.
    """
    passwords: dict[str, str] = {}
    for username, role in SEED_USERS:
        var = f"SCG_SEED_{role.upper()}_PASSWORD"
        value = env.get(var, "")
        if not value:
            raise ValueError(f"{var} is not set (put it in .env)")
        try:
            check_password_policy(value)
        except ValueError as exc:
            raise ValueError(f"{var}: {exc}") from None
        passwords[username] = value

    init_db(settings.db_path)
    conn = connect(settings.db_path)
    results: dict[str, str] = {}
    try:
        for username, role in SEED_USERS:
            if users_repo.get_by_username(conn, username) is not None:
                results[username] = "exists"
                continue
            user = users_repo.create_user(conn, username, hash_password(passwords[username]), role)
            audit_repo.log_event(
                conn, None, "user.create", ("user", user.id), "success", None,
                {"username": username, "role": role, "source": "seed_users.py"},
            )
            results[username] = "created"
    finally:
        conn.close()
    return results


def main() -> int:
    load_dotenv(PROJECT_ROOT / ".env")
    try:
        results = seed_users(load_settings(), os.environ)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for username, status in results.items():
        print(f"{username}: {status}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
