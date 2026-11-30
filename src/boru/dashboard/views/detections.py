"""Detections: alerts with their evidence, and the rule catalogue."""

import pandas as pd
import streamlit as st

from boru.dashboard import data, theme, ui

ui.header("Detections", "Every alert explains why it fired and links to its evidence.")
if not ui.require_data():
    st.stop()

url = data.db_url()
alerts = data.alerts(url)
ui.indicator_note()

c1, c2 = st.columns(2)
sev = c1.multiselect("Severity", [s for s in theme.SEVERITY_ORDER if s in set(alerts["severity"])])
rule = c2.multiselect("Rule", sorted(alerts["rule_id"].unique()))
view = alerts
if sev:
    view = view[view["severity"].isin(sev)]
if rule:
    view = view[view["rule_id"].isin(rule)]

selection = st.dataframe(
    view[["detected_at", "severity", "rule_id", "rule_name", "entity_type", "entity_value"]],
    hide_index=True,
    width="stretch",
    on_select="rerun",
    selection_mode="single-row",
    key="alerts_table",
    column_config={
        "detected_at": st.column_config.DatetimeColumn("Detected (UTC)", format="YYYY-MM-DD HH:mm"),
        "rule_id": "Rule ID",
        "rule_name": st.column_config.TextColumn("Rule", width="medium"),
        "entity_type": "Entity type",
        "entity_value": "Entity",
    },
)
st.caption(f"{len(view)} alert(s). Select one to see its evidence.")

rows = selection.selection.rows if selection else []
if rows:
    alert_id = view.iloc[rows[0]]["alert_id"]
    incident_id = view.iloc[rows[0]]["incident_id"]
    detail = data.incident_detail(url, incident_id)
    alert = next(a for a in detail.alerts if a.alert_id == alert_id)

    st.subheader(alert.rule_name)
    st.markdown(
        f"{theme.severity_badge(alert.severity.value)} "
        f'<span class="boru-muted">{theme.esc(alert.rule_id)} · '
        f"{theme.esc(alert.entity_type)}={theme.esc(alert.entity_value)} · "
        f"ATT&amp;CK {theme.esc(', '.join(alert.mitre_attack))}</span>",
        unsafe_allow_html=True,
    )
    st.markdown("**Why it fired**")
    st.write(alert.reason)
    a, b = st.columns(2)
    with a:
        st.markdown("**Evidence**")
        st.json(alert.evidence)
    with b:
        st.markdown("**Recommended investigation steps**")
        for step in alert.recommended_actions:
            st.markdown(f"- {theme.esc(step)}")
        st.markdown(f"Part of incident `{incident_id}`. Open **Investigations** to work on it.")

    ids = set(alert.event_ids)
    evidence = pd.DataFrame(
        [
            {
                "timestamp": e.timestamp,
                "event_type": e.event_type.value,
                "source_ip": e.source_ip,
                "username": e.username,
                "description": e.description,
            }
            for e in detail.events
            if e.event_id in ids
        ]
    )
    st.markdown(f"**Evidence events ({len(evidence)})**")
    st.dataframe(evidence, hide_index=True, width="stretch", height=280)

st.subheader("Rule catalogue")
catalogue = data.rules(url)
st.dataframe(
    catalogue,
    hide_index=True,
    width="stretch",
    column_config={
        "rule_id": "Rule ID",
        "kind": "Kind",
        "name": st.column_config.TextColumn("Name", width="large"),
        "default_severity": "Default severity",
        "mitre_attack": st.column_config.ListColumn("ATT&CK"),
        "alerts": st.column_config.NumberColumn("Alerts"),
    },
)
