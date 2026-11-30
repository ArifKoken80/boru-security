"""Overview: posture at a glance and the work queue."""

import streamlit as st

from boru.dashboard import charts, data, theme, ui
from boru.storage.queries import EventFilter

ui.header("Overview", "Security posture for the loaded dataset, highest risk first.")
if not ui.require_data():
    st.stop()

url = data.db_url()
ov = data.overview(url)
sev = ov["alerts_by_severity"]
ui.kpi_row(
    [
        ("Events", f"{ov['total_events']:,}", "normalized, all sources"),
        (
            "Alerts",
            ov["total_alerts"],
            f"{sev.get('high', 0) + sev.get('critical', 0)} high or critical",
        ),
        ("Open incidents", ov["open_incidents"], f"of {ov['total_incidents']} total"),
        ("High-priority open", ov["high_priority_open"], "risk priority high or critical"),
        ("High-risk sources", len(ov["high_risk_sources"]), "IPs in high-priority open incidents"),
    ]
)
ui.indicator_note()

left, right = st.columns([2, 1], gap="large")
with left:
    st.subheader("Event volume by source")
    st.plotly_chart(charts.event_volume(data.events_frame(url, EventFilter())), width="stretch")
with right:
    st.subheader("Incidents by priority")
    st.plotly_chart(
        charts.ordered_bars(ov["incidents_by_priority"], theme.PRIORITY_ORDER, title="incidents"),
        width="stretch",
    )

st.subheader("Work queue")
st.caption("Incidents ordered by risk score. Open one in **Investigations** to work on it.")
incidents = data.incidents(url)
st.dataframe(
    incidents[["risk_score", "risk_priority", "status", "alert_count", "title", "first_seen"]],
    hide_index=True,
    width="stretch",
    column_config={
        "risk_score": st.column_config.ProgressColumn(
            "Risk", min_value=0, max_value=100, format="%.1f"
        ),
        "risk_priority": "Priority",
        "status": "Status",
        "alert_count": st.column_config.NumberColumn("Alerts", width="small"),
        "title": st.column_config.TextColumn("Incident", width="large"),
        "first_seen": st.column_config.DatetimeColumn(
            "First seen (UTC)", format="YYYY-MM-DD HH:mm"
        ),
    },
)

if ov["high_risk_sources"]:
    st.subheader("High-risk sources")
    st.markdown(
        " ".join(
            f'<span class="boru-badge">{theme.esc(ip)}</span>' for ip in ov["high_risk_sources"]
        ),
        unsafe_allow_html=True,
    )

st.subheader("Recent alerts")
recent = data.alerts(url).head(8)
st.dataframe(
    recent[["detected_at", "severity", "rule_id", "entity_value", "reason"]],
    hide_index=True,
    width="stretch",
    column_config={
        "detected_at": st.column_config.DatetimeColumn("Detected (UTC)", format="MM-DD HH:mm"),
        "severity": "Severity",
        "rule_id": "Rule",
        "entity_value": "Entity",
        "reason": st.column_config.TextColumn("Why it fired", width="large"),
    },
)
