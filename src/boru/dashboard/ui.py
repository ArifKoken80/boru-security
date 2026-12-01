"""Small UI helpers shared by all views."""

from __future__ import annotations

import streamlit as st

from boru.core.exceptions import SchemaMissingError, SchemaOutdatedError
from boru.dashboard import data, theme
from boru.dashboard.i18n import t


def apply_theme() -> None:
    st.markdown(theme.CSS, unsafe_allow_html=True)


def header(title_key: str, subtitle_key: str) -> None:
    st.title(t(title_key))
    st.caption(t(subtitle_key))


def require_data() -> bool:
    """Show a helpful message instead of a stack trace when there is nothing to show."""
    try:
        data.schema_check(data.db_url())
        ready = data.database_ready(data.db_url()) and data.overview(data.db_url())["total_events"]
    except SchemaMissingError:
        ready = False  # fresh install: show the "load data" guidance below
    except SchemaOutdatedError as exc:
        st.error(str(exc))
        return False
    except Exception as exc:  # database file unreadable, wrong URL, …
        st.error(t("common.db_error", error=exc))
        return False
    if not ready:
        st.info(t("common.no_data"))
        return False
    return True


def kpi_row(items: list[tuple[str, object, str]]) -> None:
    for col, (label, value, hint) in zip(st.columns(len(items)), items, strict=True):
        col.markdown(theme.kpi(label, value, hint), unsafe_allow_html=True)


def indicator_note() -> None:
    st.markdown(
        f'<div class="boru-note">{theme.esc(t("common.indicator_note"))}</div>',
        unsafe_allow_html=True,
    )
