"""BÖRÜ Insight: Streamlit entry point.

Run with ``uv run boru dashboard`` (or ``uv run boru demo`` to load sample data first).
"""

from pathlib import Path

import streamlit as st

from boru import __version__
from boru.dashboard import data, theme, ui

VIEWS = Path(__file__).parent / "views"

st.set_page_config(
    page_title="BÖRÜ Insight",
    page_icon=str(theme.LOGO_PATH),
    layout="wide",
    initial_sidebar_state="expanded",
)
ui.apply_theme()
st.logo(str(theme.WORDMARK_PATH), icon_image=str(theme.LOGO_PATH), size="large")

page = st.navigation(
    [
        st.Page(
            VIEWS / "overview.py", title="Overview", icon=":material/space_dashboard:", default=True
        ),
        st.Page(VIEWS / "events.py", title="Events", icon=":material/list_alt:"),
        st.Page(VIEWS / "detections.py", title="Detections", icon=":material/policy:"),
        st.Page(
            VIEWS / "investigations.py", title="Investigations", icon=":material/manage_search:"
        ),
        st.Page(VIEWS / "analytics.py", title="Analytics", icon=":material/insights:"),
        st.Page(VIEWS / "reports.py", title="Reports", icon=":material/description:"),
    ]
)

with st.sidebar:
    st.divider()
    if st.button("Refresh data", icon=":material/refresh:", width="stretch"):
        data.invalidate()
        st.rerun()
    st.caption(
        f"BÖRÜ v{__version__} · educational, defensive analytics on synthetic or authorized "
        "logs. Not a production SIEM."
    )

page.run()
