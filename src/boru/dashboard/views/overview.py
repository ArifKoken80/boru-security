"""Overview: posture at a glance and the work queue."""

import streamlit as st

from boru.dashboard import charts, data, theme, ui
from boru.dashboard.i18n import fmt_int, t
from boru.storage.queries import EventFilter

ui.header("overview.title", "overview.subtitle")
if not ui.require_data():
    st.stop()
user = ui.require_login()

url = data.db_url()
ov = data.overview(url)
sev = ov["alerts_by_severity"]
ui.kpi_row(
    [
        (t("kpi.events"), fmt_int(ov["total_events"]), t("kpi.events_hint")),
        (
            t("kpi.alerts"),
            ov["total_alerts"],
            t("kpi.alerts_hint", n=sev.get("high", 0) + sev.get("critical", 0)),
        ),
        (t("kpi.open"), ov["open_incidents"], t("kpi.open_hint", n=ov["total_incidents"])),
        (t("kpi.high_open"), ov["high_priority_open"], t("kpi.high_open_hint")),
        (t("kpi.sources"), len(ov["high_risk_sources"]), t("kpi.sources_hint")),
    ]
)
ui.indicator_note()

left, right = st.columns([2, 1], gap="large")
with left:
    st.subheader(t("overview.volume"))
    st.plotly_chart(charts.event_volume(data.events_frame(url, EventFilter())), width="stretch")
with right:
    st.subheader(t("overview.by_priority"))
    st.plotly_chart(
        charts.ordered_bars(
            ov["incidents_by_priority"], theme.PRIORITY_ORDER, title=t("chart.incidents")
        ),
        width="stretch",
    )

st.subheader(t("overview.queue"))
st.caption(t("overview.queue_hint"))
queue = data.incidents(url).assign(
    risk_priority=lambda d: d["risk_priority"].map(theme.severity_label),
    status=lambda d: d["status"].map(theme.status_label),
)
st.dataframe(
    queue[["risk_score", "risk_priority", "status", "alert_count", "title", "first_seen"]],
    hide_index=True,
    width="stretch",
    column_config={
        "risk_score": st.column_config.ProgressColumn(
            t("col.risk"), min_value=0, max_value=100, format="%.1f"
        ),
        "risk_priority": t("col.priority"),
        "status": t("col.status"),
        "alert_count": st.column_config.NumberColumn(t("col.alerts"), width="small"),
        "title": st.column_config.TextColumn(t("col.incident"), width="large"),
        "first_seen": st.column_config.DatetimeColumn(
            t("col.first_seen"), format="DD.MM.YYYY HH:mm"
        ),
    },
)

if ov["high_risk_sources"]:
    st.subheader(t("overview.sources"))
    st.markdown(
        " ".join(
            f'<span class="boru-badge">{theme.esc(ip)}</span>' for ip in ov["high_risk_sources"]
        ),
        unsafe_allow_html=True,
    )

st.subheader(t("overview.recent"))
recent = data.alerts(url).head(8).assign(severity=lambda d: d["severity"].map(theme.severity_label))
st.dataframe(
    recent[["detected_at", "severity", "rule_id", "entity_value", "reason"]],
    hide_index=True,
    width="stretch",
    column_config={
        "detected_at": st.column_config.DatetimeColumn(t("col.detected"), format="DD.MM HH:mm"),
        "severity": t("col.severity"),
        "rule_id": t("col.rule"),
        "entity_value": t("col.entity"),
        "reason": st.column_config.TextColumn(t("col.reason"), width="large"),
    },
)
st.caption(t("common.engine_language"))
