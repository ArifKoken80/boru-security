"""Detections: alerts with their evidence, and the rule catalogue."""

import pandas as pd
import streamlit as st

from boru.dashboard import data, theme, ui
from boru.dashboard.i18n import t

ui.header("detections.title", "detections.subtitle")
if not ui.require_data():
    st.stop()
user = ui.require_login()

url = data.db_url()
alerts = data.alerts(url)
ui.indicator_note()

c1, c2 = st.columns(2)
sev = c1.multiselect(
    t("col.severity"),
    [s for s in theme.SEVERITY_ORDER if s in set(alerts["severity"])],
    format_func=theme.severity_label,
)
rule = c2.multiselect(t("col.rule"), sorted(alerts["rule_id"].unique()))
view = alerts
if sev:
    view = view[view["severity"].isin(sev)]
if rule:
    view = view[view["rule_id"].isin(rule)]

selection = st.dataframe(
    view.assign(severity=view["severity"].map(theme.severity_label))[
        ["detected_at", "severity", "rule_id", "rule_name", "entity_type", "entity_value"]
    ],
    hide_index=True,
    width="stretch",
    on_select="rerun",
    selection_mode="single-row",
    key="alerts_table",
    column_config={
        "detected_at": st.column_config.DatetimeColumn(
            t("col.detected"), format="DD.MM.YYYY HH:mm"
        ),
        "severity": t("col.severity"),
        "rule_id": t("col.rule_id"),
        "rule_name": st.column_config.TextColumn(t("col.rule"), width="medium"),
        "entity_type": t("col.entity_type"),
        "entity_value": t("col.entity"),
    },
)
st.caption(t("detections.count", n=len(view)))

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
    st.markdown(f"**{t('detections.why')}**")
    st.text(alert.reason)
    a, b = st.columns(2)
    with a:
        st.markdown(f"**{t('detections.evidence')}**")
        st.json(alert.evidence)
    with b:
        st.markdown(f"**{t('detections.steps')}**")
        for step in alert.recommended_actions:
            st.markdown(f"- {theme.esc(step)}")
        st.markdown(t("detections.part_of", id=incident_id))

    ids = set(alert.event_ids)
    evidence = pd.DataFrame(
        [
            {
                t("col.time"): e.timestamp,
                t("col.source"): e.source,
                t("col.type"): e.event_type.value,
                t("col.source_ip"): e.source_ip,
                t("col.username"): e.username,
                t("col.description"): e.description,
            }
            for e in detail.events
            if e.event_id in ids
        ]
    )
    st.markdown(f"**{t('detections.evidence_events', n=len(evidence))}**")
    st.dataframe(evidence, hide_index=True, width="stretch", height=280)

st.subheader(t("detections.catalogue"))
catalogue = data.rules(url)
st.dataframe(
    catalogue.assign(default_severity=catalogue["default_severity"].map(theme.severity_label)),
    hide_index=True,
    width="stretch",
    column_config={
        "rule_id": t("col.rule_id"),
        "kind": t("col.kind"),
        "name": st.column_config.TextColumn(t("col.name"), width="large"),
        "default_severity": t("col.default_severity"),
        "mitre_attack": st.column_config.ListColumn("ATT&CK"),
        "alerts": st.column_config.NumberColumn(t("col.alerts")),
    },
)
st.caption(t("common.engine_language"))
