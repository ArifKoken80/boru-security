"""Shared fixtures: a freshly migrated temporary database per test."""

import pytest

from boru.core.analysis import analyze_files
from boru.core.config import get_settings
from boru.core.pipeline import sample_inputs
from boru.storage import migrate
from boru.storage.db import create_db_engine, make_session_factory


@pytest.fixture(scope="session")
def sample_analysis():
    return analyze_files(sample_inputs(get_settings().samples_dir))


@pytest.fixture
def db_url(tmp_path):
    return f"sqlite:///{(tmp_path / 'test.db').as_posix()}"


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
