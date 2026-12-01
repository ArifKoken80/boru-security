"""Small UI helpers shared by all views."""

from __future__ import annotations

import streamlit as st

from boru.auth import AuthUser, UserService
from boru.core.config import get_settings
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


def require_login() -> AuthUser | None:
    """Gate a view behind sign-in.

    Returns the signed-in user, or None in local single-user mode (no accounts exist and
    BORU_DASHBOARD_AUTH is "auto"). Stops the page while showing the sign-in form.
    The session is re-checked against the database on every run, so disabling an account
    takes effect immediately.
    """
    with data.session() as s:
        users = UserService(s)
        account_count = users.count()
        current = st.session_state.get("auth_user")
        if current:
            user = users.get_active(current)
            if user is not None:
                st.session_state["auth_role"] = user.role  # role changes apply immediately
                return user
            st.session_state.pop("auth_user", None)
            st.session_state.pop("auth_role", None)

    if account_count == 0:
        if get_settings().dashboard_auth == "auto":
            st.sidebar.caption(t("auth.local_mode"))
            return None
        st.error(t("auth.no_accounts"))
        st.stop()

    _, middle, _ = st.columns([1, 1, 1])
    with middle, st.form("login_form"):
        st.subheader(t("auth.title"))
        username = st.text_input(t("auth.username"), autocomplete="username")
        password = st.text_input(
            t("auth.password"), type="password", autocomplete="current-password"
        )
        if st.form_submit_button(t("auth.login"), type="primary", width="stretch"):
            with data.session() as s:
                user = UserService(s).authenticate(username, password)
            if user is not None:
                st.session_state["auth_user"] = user.username
                st.session_state["auth_role"] = user.role
                st.rerun()
            st.error(t("auth.failed"))
    st.stop()


def can_write(user: AuthUser | None) -> bool:
    return user is None or user.can_write


def kpi_row(items: list[tuple[str, object, str]]) -> None:
    for col, (label, value, hint) in zip(st.columns(len(items)), items, strict=True):
        col.markdown(theme.kpi(label, value, hint), unsafe_allow_html=True)


def indicator_note() -> None:
    st.markdown(
        f'<div class="boru-note">{theme.esc(t("common.indicator_note"))}</div>',
        unsafe_allow_html=True,
    )
