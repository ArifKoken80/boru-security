"""Shared fixtures: a freshly migrated temporary database per test.

By default each test gets its own SQLite file. When ``BORU_TEST_POSTGRES_URL`` points at a
PostgreSQL server (as in CI), each test instead gets its own freshly created PostgreSQL
database, so the same storage, migration, workflow, CLI and dashboard tests also prove
PostgreSQL compatibility.
"""

import os
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from boru.core.analysis import analyze_files
from boru.core.config import get_settings
from boru.core.pipeline import sample_inputs
from boru.storage import migrate
from boru.storage.db import create_db_engine, make_session_factory

POSTGRES_URL = os.environ.get("BORU_TEST_POSTGRES_URL")


@pytest.fixture(scope="session")
def sample_analysis():
    return analyze_files(sample_inputs(get_settings().samples_dir))


@pytest.fixture
def db_url(tmp_path):
    if not POSTGRES_URL:
        yield f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
        return

    name = f"boru_test_{uuid.uuid4().hex[:12]}"
    admin = create_engine(POSTGRES_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield make_url(POSTGRES_URL).set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as conn:
            # FORCE closes connections a test may have left open (PostgreSQL 13+).
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture
def engine(db_url):
    migrate.upgrade(db_url)  # schema comes from the real migrations, not create_all()
    engine = create_db_engine(db_url)
    yield engine
    engine.dispose()


@pytest.fixture
def session(engine):
    factory = make_session_factory(engine)
    with factory() as session:
        yield session
        session.rollback()


@pytest.fixture
def cli_db(db_url, monkeypatch):
    """Point the CLI (which reads settings) at a temporary database."""
    monkeypatch.setenv("BORU_DATABASE_URL", db_url)
    get_settings.cache_clear()
    yield db_url
    get_settings.cache_clear()
