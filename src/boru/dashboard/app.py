"""BÖRÜ Insight: Streamlit entry point.

Run with ``uv run boru dashboard`` (or ``uv run boru demo`` to load sample data first).
"""

from pathlib import Path

import streamlit as st

from boru import __version__
from boru.core.config import get_settings
from boru.dashboard import data, theme, ui
from boru.dashboard.i18n import LANGUAGES, current_language, t

VIEWS = Path(__file__).parent / "views"

st.set_page_config(
    page_title="BÖRÜ Insight",
    page_icon=str(theme.LOGO_PATH),
    layout="wide",
    initial_sidebar_state="expanded",
)

# Language first: every label below depends on it.
if "lang" not in st.session_state:
    st.session_state["lang"] = get_settings().ui_language

ui.apply_theme()
st.logo(str(theme.wordmark_path(current_language())), icon_image=str(theme.LOGO_PATH), size="large")

page = st.navigation(
    [
        st.Page(
            VIEWS / "overview.py",
            title=t("nav.overview"),
            icon=":material/space_dashboard:",
            default=True,
        ),
        st.Page(VIEWS / "events.py", title=t("nav.events"), icon=":material/list_alt:"),
        st.Page(VIEWS / "detections.py", title=t("nav.detections"), icon=":material/policy:"),
        st.Page(
            VIEWS / "investigations.py",
            title=t("nav.investigations"),
            icon=":material/manage_search:",
        ),
        st.Page(VIEWS / "analytics.py", title=t("nav.analytics"), icon=":material/insights:"),
        st.Page(VIEWS / "reports.py", title=t("nav.reports"), icon=":material/description:"),
    ]
)

with st.sidebar:
    st.segmented_control(
        t("app.language"),
        list(LANGUAGES),
        format_func=LANGUAGES.get,
        key="lang",
        width="stretch",
    )
    if st.session_state.get("auth_user"):
        role = st.session_state.get("auth_role", "viewer")
        st.caption(
            t("auth.signed_in_as", user=st.session_state["auth_user"], role=t(f"role.{role}"))
        )
        if st.button(t("auth.logout"), icon=":material/logout:", width="stretch"):
            st.session_state.pop("auth_user", None)
            st.session_state.pop("auth_role", None)
            st.rerun()
    if st.button(t("app.refresh"), icon=":material/refresh:", width="stretch"):
        data.invalidate()
        st.rerun()
    st.caption(t("app.footer", version=__version__))

page.run()
