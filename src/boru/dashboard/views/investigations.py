"""Investigations: open an incident, review evidence, change status, add notes."""

import pandas as pd
import streamlit as st

from boru.core.exceptions import BoruError
from boru.dashboard import charts, data, theme, ui
from boru.investigation import InvestigationService

ui.header("Investigations", "Review an incident's evidence and record what you find.")
if not ui.require_data():
    st.stop()

url = data.db_url()
incidents = data.incidents(url)

status_filter = st.segmented_control(
    "Status", ["All", *theme.STATUS_LABELS.values()], default="All", key="inv_status"
)
pool = incidents
if status_filter and status_filter != "All":
    code = next(k for k, v in theme.STATUS_LABELS.items() if v == status_filter)
    pool = incidents[incidents["status"] == code]
if pool.empty:
    st.info("No incidents with this status.")
    st.stop()

labels = {
    r.incident_id: (
        f"{r.risk_score:5.1f} · {r.risk_priority:<8} · {theme.STATUS_LABELS[r.status]} · {r.title}"
    )
    for r in pool.itertuples()
}
incident_id = st.selectbox(
    "Incident (highest risk first)", list(labels), format_func=labels.get, key="inv_incident"
)
detail = data.incident_detail(url, incident_id)
inc, risk = detail.incident, detail.risk
with data.session() as s:
    view = InvestigationService(s).get(incident_id)

st.markdown(
    f"### {theme.esc(inc.title)}\n"
    f"{theme.severity_badge(risk.priority)} "
    f'<span class="boru-badge">risk {risk.score:g}/100</span> '
    f"{theme.status_badge(view.status.value)} "
    f'<span class="boru-badge">assignee: {theme.esc(view.assignee or "—")}</span> '
    f'<span class="boru-muted">&nbsp;{inc.first_seen:%Y-%m-%d %H:%M} → '
    f"{inc.last_seen:%H:%M} UTC · <code>{theme.esc(inc.incident_id)}</code></span>",
    unsafe_allow_html=True,
)
ui.indicator_note()

tab_summary, tab_timeline, tab_alerts, tab_work, tab_history = st.tabs(
    ["Summary", "Timeline", f"Alerts ({len(detail.alerts)})", "Notes & status", "History"]
)

with tab_summary:
    left, right = st.columns([1, 1], gap="large")
    with left:
        st.markdown("**Why these alerts are grouped**")
        st.write(inc.summary)
        for link in inc.links:
            st.markdown(f"- {theme.esc(link.explanation)}")
        st.markdown("**Entities**")
        st.markdown(
            "IPs: "
            + ", ".join(f"`{ip}`" for ip in inc.source_ips)
            + "  \nAccounts: "
            + (", ".join(f"`{u}`" for u in inc.usernames) or "—")
        )
    with right:
        st.markdown("**Risk score breakdown**")
        st.caption(risk.summary)
        st.plotly_chart(charts.risk_breakdown(risk), width="stretch")
        with st.expander("How each factor was scored"):
            st.dataframe(
                pd.DataFrame([f.model_dump() for f in risk.factors])[
                    ["name", "raw_value", "normalized", "weight", "points", "explanation"]
                ].astype({"raw_value": str}),
                hide_index=True,
                width="stretch",
            )
        st.caption(risk.disclaimer)

with tab_timeline:
    events = pd.DataFrame(
        [
            {
                "timestamp": e.timestamp,
                "source": e.source,
                "event_type": e.event_type.value,
                "source_ip": e.source_ip,
                "username": e.username,
                "description": e.description,
            }
            for e in detail.events
        ]
    )
    alert_marks = pd.DataFrame(
        [{"detected_at": a.detected_at, "rule_id": a.rule_id} for a in detail.alerts]
    )
    st.plotly_chart(charts.incident_timeline(events, alert_marks), width="stretch")
    st.dataframe(events, hide_index=True, width="stretch", height=320)

with tab_alerts:
    for a in detail.alerts:
        with st.expander(
            f"{a.severity.value.upper()} · {a.rule_id} · {a.rule_name}", expanded=True
        ):
            st.write(a.reason)
            c1, c2 = st.columns(2)
            c1.markdown("**Evidence**")
            c1.json(a.evidence)
            c2.markdown("**Recommended steps**")
            for step in a.recommended_actions:
                c2.markdown(f"- {theme.esc(step)}")
            c2.caption("ATT&CK: " + ", ".join(a.mitre_attack))

with tab_work:
    actor = st.text_input(
        "Your name", value=st.session_state.get("analyst", "analyst"), key="analyst"
    )
    c1, c2 = st.columns(2, gap="large")
    with c1, st.form("status_form", clear_on_submit=True):
        st.markdown(f"**Change status** (currently *{theme.STATUS_LABELS[view.status.value]}*)")
        target = st.selectbox(
            "New status",
            [s.value for s in view.allowed_transitions],
            format_func=lambda s: theme.STATUS_LABELS[s],
        )
        comment = st.text_area(
            "Comment", placeholder="Required when closing: what did you verify?", height=90
        )
        if st.form_submit_button("Update status", type="primary"):
            try:
                with data.session() as s:
                    InvestigationService(s).change_status(
                        incident_id, target, actor=actor, comment=comment
                    )
                data.invalidate()
                st.rerun()
            except BoruError as exc:
                st.error(str(exc))
    with c2:
        with st.form("note_form", clear_on_submit=True):
            st.markdown("**Add a note**")
            body = st.text_area("Note", height=90, placeholder="Findings, contacts, next steps…")
            if st.form_submit_button("Add note"):
                try:
                    with data.session() as s:
                        InvestigationService(s).add_note(incident_id, author=actor, body=body)
                    data.invalidate()
                    st.rerun()
                except BoruError as exc:
                    st.error(str(exc))
        with st.form("assign_form", clear_on_submit=True):
            st.markdown("**Assign**")
            assignee = st.text_input("Assignee", value=view.assignee or "")
            if st.form_submit_button("Save assignment"):
                try:
                    with data.session() as s:
                        InvestigationService(s).assign(incident_id, assignee, actor=actor)
                    data.invalidate()
                    st.rerun()
                except BoruError as exc:
                    st.error(str(exc))

    if view.resolution:
        st.markdown(f"**Resolution:** {theme.esc(view.resolution)}")
    st.markdown(f"**Notes ({len(view.notes)})**")
    for note in reversed(view.notes):
        st.markdown(
            f'<div class="boru-note"><b>{theme.esc(note.author)}</b> · '
            f"{note.created_at:%Y-%m-%d %H:%M} UTC<br/>{theme.esc(note.body)}</div>",
            unsafe_allow_html=True,
        )

with tab_history:
    st.caption("Append-only audit trail. Entries are never edited.")
    st.dataframe(
        pd.DataFrame([h.model_dump() for h in view.history]).drop(columns=["id"]),
        hide_index=True,
        width="stretch",
        column_config={
            "changed_at": st.column_config.DatetimeColumn(
                "When (UTC)", format="YYYY-MM-DD HH:mm:ss"
            )
        },
    )
