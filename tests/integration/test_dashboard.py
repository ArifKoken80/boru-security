"""Headless tests for every dashboard view using Streamlit's AppTest."""

from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest

from boru.cli import main
from boru.core.config import get_settings

DASHBOARD = Path(__file__).parents[2] / "src" / "boru" / "dashboard"
VIEWS = ["overview", "events", "detections", "investigations", "analytics", "reports"]
TITLES_TR = {
    "overview": "Genel Bakış",
    "events": "Olaylar",
    "detections": "Tespitler",
    "investigations": "İncelemeler",
    "analytics": "Analitik",
    "reports": "Raporlar",
}
TIMEOUT = 60


@pytest.fixture
def loaded_db(cli_db):
    assert main(["load"]) == 0
    from streamlit import cache_data, cache_resource

    cache_data.clear()
    cache_resource.clear()
    return cli_db


def _run(view: str) -> AppTest:
    at = AppTest.from_file(str(DASHBOARD / "views" / f"{view}.py"), default_timeout=TIMEOUT)
    return at.run()


@pytest.mark.parametrize("view", VIEWS)
def test_view_renders_in_turkish_by_default(loaded_db, view):
    at = _run(view)
    assert not at.exception, at.exception
    assert at.title[0].value == TITLES_TR[view]


@pytest.mark.parametrize("view", VIEWS)
def test_view_renders_in_english(loaded_db, monkeypatch, view):
    monkeypatch.setenv("BORU_UI_LANGUAGE", "en")
    get_settings.cache_clear()
    at = _run(view)
    assert not at.exception, at.exception
    assert at.title[0].value.lower() == view


def test_language_switch_in_app(loaded_db):
    at = AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=TIMEOUT).run()
    assert at.session_state["lang"] == "tr"
    assert at.title[0].value == "Genel Bakış"
    at.session_state["lang"] = "en"
    at.run()
    assert not at.exception, at.exception
    assert at.title[0].value == "Overview"


def test_app_entrypoint_renders(loaded_db):
    at = AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=TIMEOUT).run()
    assert not at.exception, at.exception


@pytest.mark.parametrize("view", VIEWS)
def test_empty_database_shows_guidance(cli_db, view):
    from streamlit import cache_data, cache_resource

    cache_data.clear()
    cache_resource.clear()
    at = _run(view)
    assert not at.exception, at.exception
    assert any("boru demo" in i.value for i in at.info)


def test_overview_kpis(loaded_db):
    at = _run("overview")
    html = " ".join(m.value for m in at.markdown)
    assert "2.258" in html  # total events KPI, Turkish thousands separator


def test_events_filter_by_ip(loaded_db):
    at = _run("events")
    at.text_input[0].set_value("203.0.113.45").run()
    assert not at.exception
    assert any("**41** eşleşen olay" in m.value for m in at.markdown)


def test_investigation_status_change_via_form(loaded_db):
    from boru.investigation import InvestigationService
    from boru.storage.db import create_db_engine, make_session_factory

    at = _run("investigations")
    incident_id = at.selectbox[0].value  # highest-risk incident is preselected
    at.selectbox[1].set_value("investigating")  # "New status" inside the status form
    at.button[0].click().run()  # "Update status"
    assert not at.exception, at.exception
    assert not at.error, [e.value for e in at.error]

    engine = create_db_engine(loaded_db)
    with make_session_factory(engine)() as s:
        view = InvestigationService(s).get(incident_id)
    engine.dispose()
    assert view.status == "investigating"
    assert view.history[-1].action == "status_changed"
    assert view.history[-1].actor == "analyst"


def test_closing_without_comment_shows_error(loaded_db):
    at = _run("investigations")
    at.selectbox[1].set_value("false_positive")
    at.button[0].click().run()
    assert any("justification" in e.value for e in at.error)


def test_database_url_comes_from_settings(loaded_db):
    assert get_settings().database_url == loaded_db


def test_reports_view_generates_downloadable_report(loaded_db):
    at = _run("reports")
    at.button[0].click().run()  # "Generate report" (incident, Markdown by default)
    assert not at.exception, at.exception
    assert any("oluşturuldu" in s.value for s in at.success)


def test_every_translation_complete_and_formats():
    from boru.dashboard.i18n import LANGUAGES, STRINGS, t

    for key, entry in STRINGS.items():
        assert set(entry) == set(LANGUAGES), key
        for lang in LANGUAGES:
            assert entry[lang].strip(), (key, lang)
    assert t("events.matching", "tr", n=3) == "**3** eşleşen olay · en yeni önce"
    assert t("missing.key") == "missing.key"  # visible, not fatal
    from boru.dashboard.i18n import fmt_int

    assert (fmt_int(2258, "tr"), fmt_int(2258, "en")) == ("2.258", "2,258")


def test_turkish_ui_is_free_of_english_labels(loaded_db):
    at = _run("overview")
    labels = [m.value for m in at.markdown] + [h.value for h in at.subheader]
    joined = " ".join(labels)
    for english in ("Open incidents", "Work queue", "Recent alerts", "High-risk sources"):
        assert english not in joined
