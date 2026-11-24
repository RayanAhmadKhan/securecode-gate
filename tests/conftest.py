"""Shared fixtures: every test gets its own temp SQLite DB and upload dir."""
from __future__ import annotations

import dataclasses
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.auth import passwords
from backend.app.config import CSRF_HEADER_NAME, Settings, load_settings
from backend.app.db import users_repo
from backend.app.db.connection import connect
from backend.app.db.users_repo import User
from backend.app.main import create_app

TEST_PASSWORD = "correct-horse-battery-staple"
GENERATED_ZIPS = Path(__file__).resolve().parents[1] / "fixtures" / "malicious_zips"


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--update-snapshots",
        action="store_true",
        default=False,
        help="Rewrite fixtures/expected/ from the current engine output (tests/test_t3_regression.py). "
        "Use only for a deliberate engine change, and review the diff before committing.",
    )


@pytest.fixture(scope="session")
def update_snapshots(request: pytest.FixtureRequest) -> bool:
    return bool(request.config.getoption("--update-snapshots"))


@pytest.fixture(scope="session")
def malicious_zips(tmp_path_factory) -> dict[str, Path]:
    """The generated attack ZIPs, keyed by case name (see scripts/make_malicious_zips.py).

    CI generates them into fixtures/malicious_zips/ before pytest; locally they are generated
    into a temp folder if that directory is incomplete. Re-run the script after changing it.
    """
    from scripts.make_malicious_zips import CASES, generate

    existing = {key: GENERATED_ZIPS / case.filename for key, case in CASES.items()}
    if all(path.is_file() for path in existing.values()):
        return existing
    return generate(tmp_path_factory.mktemp("malicious_zips"))


@pytest.fixture(autouse=True)
def fast_bcrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    """bcrypt cost 4 instead of 12 in tests (production cost is unchanged)."""
    monkeypatch.setattr(passwords, "BCRYPT_ROUNDS", 4)
    monkeypatch.setattr(passwords, "_dummy_hash", None)


@pytest.fixture
def settings(tmp_path) -> Settings:
    # load_settings({}) ignores the developer's .env and shell, so tests are reproducible.
    return dataclasses.replace(
        load_settings({}),
        db_path=tmp_path / "test.db",
        upload_tmp_dir=tmp_path / "uploads",
    )


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    return create_app(settings)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    # The context manager runs the lifespan, which creates the schema in the temp DB.
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def db(client: TestClient, settings: Settings) -> Iterator[sqlite3.Connection]:
    """Direct connection to the test DB (schema already initialized by `client`)."""
    conn = connect(settings.db_path)
    try:
        yield conn
    finally:
        conn.close()


@pytest.fixture
def create_user(db: sqlite3.Connection) -> Callable[..., User]:
    """create_user("analyst") -> User with username "analyst" and TEST_PASSWORD."""

    def _create(role: str, username: str | None = None, password: str = TEST_PASSWORD) -> User:
        return users_repo.create_user(db, username or role, passwords.hash_password(password), role)

    return _create


@pytest.fixture
def login_as(client: TestClient, create_user) -> Callable[..., str]:
    """login_as("viewer") creates the user, logs `client` in, sets the CSRF header, returns it."""

    def _login(role: str, username: str | None = None) -> str:
        user = create_user(role, username)
        response = client.post(
            "/api/auth/login", json={"username": user.username, "password": TEST_PASSWORD}
        )
        assert response.status_code == 200, response.text
        csrf = response.json()["csrf_token"]
        client.headers[CSRF_HEADER_NAME] = csrf
        return csrf

    return _login
