"""Reports: generate, preview and download investigation reports."""

import streamlit as st

from boru.core.exceptions import BoruError
from boru.dashboard import data, theme, ui
from boru.dashboard.i18n import t
from boru.reporting import MEDIA_TYPES, generate_report, get_report, list_reports

FORMAT_LABELS = {"md": "Markdown", "html": "HTML", "json": "JSON"}

ui.header("reports.title", "reports.subtitle")
if not ui.require_data():
    st.stop()
user = ui.require_login()

url = data.db_url()
incidents = data.incidents(url)

with st.container(border=True):
    c1, c2, c3 = st.columns([1, 2, 1])
    kind = c1.radio(
        t("reports.type"), ["incident", "summary"], format_func=lambda k: t(f"reports.kind.{k}")
    )
    incident_id = None
    if kind == "incident":
        labels = {
            r.incident_id: f"{r.risk_score:5.1f} · {theme.status_label(r.status)} · {r.title}"
            for r in incidents.itertuples()
        }
        incident_id = c2.selectbox(t("col.incident"), list(labels), format_func=labels.get)
    else:
        c2.markdown(t("reports.summary_hint"))
    fmt = c3.selectbox(t("reports.format"), list(FORMAT_LABELS), format_func=FORMAT_LABELS.get)
    if user is None:
        author = c3.text_input(
            t("reports.author"), value=st.session_state.get("analyst", "analyst")
        )
    else:
        author = user.username
        c3.caption(t("auth.signed_in_as", user=user.username, role=t(f"role.{user.role}")))
    st.caption(t("reports.language_note"))

    if not ui.can_write(user):
        st.info(t("auth.viewer_readonly"))
    elif st.button(t("reports.generate"), type="primary", icon=":material/description:"):
        try:
            with data.session() as s:
                report = generate_report(s, kind, fmt, created_by=author, incident_id=incident_id)
            st.session_state["last_report_id"] = report.id
        except BoruError as exc:
            st.error(str(exc))

last_id = st.session_state.get("last_report_id")
if last_id:
    with data.session() as s:
        report = get_report(s, last_id)
    st.success(t("reports.generated", id=report.id, title=report.title))
    st.download_button(
        t("reports.download", name=report.filename),
        report.content.encode("utf-8"),
        file_name=report.filename,
        mime=MEDIA_TYPES[report.format],
        icon=":material/download:",
    )
    with st.expander(t("reports.preview"), expanded=True):
        if report.format == "md":
            # No unsafe_allow_html: any HTML in log-derived text stays inert.
            st.markdown(report.content)
        elif report.format == "json":
            st.code(report.content[:20000], language="json")
        else:
            st.caption(t("reports.html_hint"))
            st.code(report.content[:4000], language="html")

st.subheader(t("reports.previous"))
with data.session() as s:
    stored = list_reports(s, limit=25)
if not stored:
    st.caption(t("reports.none"))
for r in stored:
    cols = st.columns([4, 1, 1, 2])
    cols[0].markdown(f"**#{r.id}** {theme.esc(r.title)}", unsafe_allow_html=True)
    cols[1].text(r.format)
    cols[2].text(r.created_by)
    cols[3].download_button(
        t("reports.download_short"),
        r.content.encode("utf-8"),
        file_name=r.filename,
        mime=MEDIA_TYPES[r.format],
        key=f"dl_{r.id}",
    )
