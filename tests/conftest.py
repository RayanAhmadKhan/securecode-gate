"""Shared fixtures: every test gets its own temp SQLite DB and upload dir."""
from __future__ import annotations

import dataclasses
import sqlite3
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.config import Settings, load_settings
from backend.app.db.connection import connect
from backend.app.main import create_app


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
