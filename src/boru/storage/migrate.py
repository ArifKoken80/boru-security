"""Programmatic Alembic access (used by the CLI, tests and the demo)."""

from __future__ import annotations

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory

from boru.core.config import PROJECT_ROOT, get_settings
from boru.storage.db import create_db_engine


def alembic_config(url: str | None = None) -> Config:
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "migrations"))
    # ConfigParser treats "%" as interpolation; escape it (e.g. URL-encoded passwords).
    cfg.set_main_option("sqlalchemy.url", (url or get_settings().database_url).replace("%", "%%"))
    cfg.attributes["configure_logger"] = False
    return cfg


def upgrade(url: str | None = None, revision: str = "head") -> None:
    command.upgrade(alembic_config(url), revision)


def downgrade(url: str | None = None, revision: str = "base") -> None:
    command.downgrade(alembic_config(url), revision)


def current_revision(url: str | None = None) -> str | None:
    engine = create_db_engine(url)
    try:
        with engine.connect() as conn:
            return MigrationContext.configure(conn).get_current_revision()
    finally:
        engine.dispose()


def head_revision() -> str | None:
    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def ensure_current(url: str | None = None) -> None:
    """Fail with a clear instruction instead of an SQL error when the schema is stale."""
    from boru.core.exceptions import SchemaMissingError, SchemaOutdatedError

    current, head = current_revision(url), head_revision()
    if current is None:
        raise SchemaMissingError(
            "database has no BÖRÜ schema yet: run `uv run boru demo` (sample data) "
            "or `uv run boru db upgrade`"
        )
    if current != head:
        raise SchemaOutdatedError(
            f"database schema is at revision {current}, expected {head}: "
            "run `uv run boru db upgrade`"
        )
