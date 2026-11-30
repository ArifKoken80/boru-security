"""Reports: generate, preview and download investigation reports."""

import streamlit as st

from boru.core.exceptions import BoruError
from boru.dashboard import data, theme, ui
from boru.reporting import MEDIA_TYPES, generate_report, get_report, list_reports

FORMAT_LABELS = {"md": "Markdown", "html": "HTML (self-contained)", "json": "JSON"}

ui.header("Reports", "Export incident findings and detection statistics.")
if not ui.require_data():
    st.stop()

url = data.db_url()
incidents = data.incidents(url)

with st.container(border=True):
    c1, c2, c3 = st.columns([1, 2, 1])
    kind = c1.radio(
        "Report type",
        ["incident", "summary"],
        format_func={"incident": "Incident", "summary": "Detection summary"}.get,
    )
    incident_id = None
    if kind == "incident":
        labels = {
            r.incident_id: f"{r.risk_score:5.1f} · {theme.STATUS_LABELS[r.status]} · {r.title}"
            for r in incidents.itertuples()
        }
        incident_id = c2.selectbox("Incident", list(labels), format_func=labels.get)
    else:
        c2.markdown(
            "Covers every stored event, alert and incident: counts by severity, priority and "
            "status, incidents by risk, rule frequency and top sources."
        )
    fmt = c3.selectbox("Format", list(FORMAT_LABELS), format_func=FORMAT_LABELS.get)
    author = c3.text_input("Author", value=st.session_state.get("analyst", "analyst"))

    if st.button("Generate report", type="primary", icon=":material/description:"):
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
    st.success(f"Report #{report.id} generated: {report.title}")
    st.download_button(
        f"Download {report.filename}",
        report.content.encode("utf-8"),
        file_name=report.filename,
        mime=MEDIA_TYPES[report.format],
        icon=":material/download:",
    )
    with st.expander("Preview", expanded=True):
        if report.format == "md":
            # st.markdown without unsafe_allow_html: any HTML in log-derived text stays inert.
            st.markdown(report.content)
        elif report.format == "json":
            st.code(report.content[:20000], language="json")
        else:
            st.caption(
                "Source preview. Download and open the file in a browser to see the rendered "
                "report (it is self-contained and makes no network requests)."
            )
            st.code(report.content[:4000], language="html")

st.subheader("Previously generated")
with data.session() as s:
    stored = list_reports(s, limit=25)
if not stored:
    st.caption("No reports yet.")
for r in stored:
    cols = st.columns([4, 1, 1, 2])
    cols[0].markdown(f"**#{r.id}** {theme.esc(r.title)}", unsafe_allow_html=True)
    cols[1].markdown(r.format)
    cols[2].markdown(r.created_by)
    cols[3].download_button(
        "Download",
        r.content.encode("utf-8"),
        file_name=r.filename,
        mime=MEDIA_TYPES[r.format],
        key=f"dl_{r.id}",
    )
