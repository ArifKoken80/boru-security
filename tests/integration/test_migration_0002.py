"""Migration 0002 must work on a database that already contains reports."""

from datetime import UTC, datetime

from sqlalchemy import text

from boru.storage import migrate
from boru.storage.db import create_db_engine


def test_upgrade_backfills_existing_reports(db_url):
    migrate.upgrade(db_url, "0001")
    engine = create_db_engine(db_url)
    now = datetime(2026, 11, 30, tzinfo=UTC).strftime("%Y-%m-%d %H:%M:%S.%f")
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO reports (incident_id, title, format, content, created_by, created_at) "
                "VALUES (NULL, 'old summary', 'md', '# x', 'tester', :now)"
            ),
            {"now": now},
        )
    engine.dispose()

    migrate.upgrade(db_url)  # 0001 -> head

    engine = create_db_engine(db_url)
    with engine.connect() as conn:
        kinds = conn.execute(text("SELECT kind FROM reports")).scalars().all()
    engine.dispose()
    assert kinds == ["summary"]
    assert migrate.current_revision(db_url) == migrate.head_revision()


def test_downgrade_to_0001_and_back(db_url):
    migrate.upgrade(db_url)
    migrate.downgrade(db_url, "0001")
    assert migrate.current_revision(db_url) == "0001"
    migrate.upgrade(db_url)
    assert migrate.current_revision(db_url) == migrate.head_revision()


def test_cli_refuses_stale_schema_with_instruction(cli_db, capsys):
    from boru.cli import main

    migrate.upgrade(cli_db, "0001")
    assert main(["incident", "list"]) == 1
    assert "boru db upgrade" in capsys.readouterr().err
    assert main(["db", "upgrade"]) == 0
    assert main(["incident", "list"]) == 0


def test_cli_on_empty_database_suggests_demo(cli_db, capsys):
    from boru.cli import main

    assert main(["report", "list"]) == 1
    assert "boru demo" in capsys.readouterr().err


def test_dashboard_reports_stale_schema(cli_db):
    import pytest

    pytest.importorskip("streamlit")
    from streamlit import cache_data, cache_resource
    from streamlit.testing.v1 import AppTest

    from boru.core.config import PROJECT_ROOT

    migrate.upgrade(cli_db, "0001")
    cache_data.clear()
    cache_resource.clear()
    view = PROJECT_ROOT / "src" / "boru" / "dashboard" / "views" / "overview.py"
    at = AppTest.from_file(str(view), default_timeout=60).run()
    assert not at.exception
    assert any("boru db upgrade" in e.value for e in at.error)
