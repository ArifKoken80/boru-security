"""Investigations: open an incident, review evidence, change status, add notes."""

import pandas as pd
import streamlit as st

from boru.core.exceptions import BoruError
from boru.dashboard import charts, data, theme, ui
from boru.dashboard.i18n import t
from boru.investigation import InvestigationService

ui.header("inv.title", "inv.subtitle")
if not ui.require_data():
    st.stop()
user = ui.require_login()

url = data.db_url()
incidents = data.incidents(url)

status_filter = st.segmented_control(
    t("inv.status_filter"),
    ["all", *theme.STATUSES],
    format_func=lambda s: t(f"status.{s}"),
    default="all",
    key="inv_status",
)
pool = incidents
if status_filter and status_filter != "all":
    pool = incidents[incidents["status"] == status_filter]
if pool.empty:
    st.info(t("inv.none"))
    st.stop()

labels = {
    r.incident_id: (
        f"{r.risk_score:5.1f} · {theme.severity_label(r.risk_priority)} · "
        f"{theme.status_label(r.status)} · {r.title}"
    )
    for r in pool.itertuples()
}
incident_id = st.selectbox(
    t("inv.select"), list(labels), format_func=labels.get, key="inv_incident"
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
    f'<span class="boru-badge">{theme.esc(t("inv.assignee"))}: '
    f"{theme.esc(view.assignee or '—')}</span> "
    f'<span class="boru-muted">&nbsp;{inc.first_seen:%d.%m.%Y %H:%M} → '
    f"{inc.last_seen:%H:%M} UTC · <code>{theme.esc(inc.incident_id)}</code></span>",
    unsafe_allow_html=True,
)
ui.indicator_note()

tab_summary, tab_timeline, tab_alerts, tab_work, tab_history = st.tabs(
    [
        t("inv.tab_summary"),
        t("inv.tab_timeline"),
        t("inv.tab_alerts", n=len(detail.alerts)),
        t("inv.tab_work"),
        t("inv.tab_history"),
    ]
)

with tab_summary:
    left, right = st.columns([1, 1], gap="large")
    with left:
        st.markdown(f"**{t('inv.why_grouped')}**")
        st.text(inc.summary)
        for link in inc.links:
            st.markdown(f"- {theme.esc(link.explanation)}")
        st.markdown(f"**{t('inv.entities')}**")
        st.markdown(
            f"{t('inv.ips')}: "
            + ", ".join(f"`{ip}`" for ip in inc.source_ips)
            + f"  \n{t('inv.accounts')}: "
            + (", ".join(f"`{u}`" for u in inc.usernames) or "—")
        )
    with right:
        st.markdown(f"**{t('inv.risk_breakdown')}**")
        st.caption(risk.summary)
        st.plotly_chart(charts.risk_breakdown(risk), width="stretch")
        with st.expander(t("inv.factor_table")):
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
    st.dataframe(
        events,
        hide_index=True,
        width="stretch",
        height=320,
        column_config={
            "timestamp": st.column_config.DatetimeColumn(t("col.time"), format="DD.MM HH:mm:ss"),
            "source": t("col.source"),
            "event_type": t("col.type"),
            "source_ip": t("col.source_ip"),
            "username": t("col.username"),
            "description": st.column_config.TextColumn(t("col.description"), width="large"),
        },
    )

with tab_alerts:
    for a in detail.alerts:
        label = f"{theme.severity_label(a.severity.value).upper()} · {a.rule_id} · {a.rule_name}"
        with st.expander(label, expanded=True):
            st.text(a.reason)
            c1, c2 = st.columns(2)
            c1.markdown(f"**{t('detections.evidence')}**")
            c1.json(a.evidence)
            c2.markdown(t("inv.steps"))
            for step in a.recommended_actions:
                c2.markdown(f"- {theme.esc(step)}")
            c2.caption("ATT&CK: " + ", ".join(a.mitre_attack))
    st.caption(t("common.engine_language"))

with tab_work:
    if not ui.can_write(user):
        st.info(t("auth.viewer_readonly"))
    else:
        if user is None:  # local single-user mode: the analyst types their name
            actor = st.text_input(
                t("inv.your_name"), value=st.session_state.get("analyst", "analyst"), key="analyst"
            )
        else:  # signed in: the audit trail records the authenticated account, not free text
            actor = user.username
            st.caption(t("auth.signed_in_as", user=user.username, role=t(f"role.{user.role}")))
        c1, c2 = st.columns(2, gap="large")
        with c1, st.form("status_form", clear_on_submit=True):
            st.markdown(t("inv.change_status", status=theme.status_label(view.status.value)))
            target = st.selectbox(
                t("inv.new_status"),
                [s.value for s in view.allowed_transitions],
                format_func=theme.status_label,
            )
            comment = st.text_area(t("inv.comment"), placeholder=t("inv.comment_hint"), height=90)
            if st.form_submit_button(t("inv.update_status"), type="primary"):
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
                st.markdown(t("inv.add_note"))
                body = st.text_area(t("inv.note"), height=90, placeholder=t("inv.note_hint"))
                if st.form_submit_button(t("inv.add_note_button")):
                    try:
                        with data.session() as s:
                            InvestigationService(s).add_note(incident_id, author=actor, body=body)
                        data.invalidate()
                        st.rerun()
                    except BoruError as exc:
                        st.error(str(exc))
            with st.form("assign_form", clear_on_submit=True):
                st.markdown(t("inv.assign"))
                assignee = st.text_input(t("inv.assignee_label"), value=view.assignee or "")
                if st.form_submit_button(t("inv.save_assignment")):
                    try:
                        with data.session() as s:
                            InvestigationService(s).assign(incident_id, assignee, actor=actor)
                        data.invalidate()
                        st.rerun()
                    except BoruError as exc:
                        st.error(str(exc))

    if view.resolution:
        st.markdown(f"{t('inv.resolution')} {theme.esc(view.resolution)}")
    st.markdown(t("inv.notes", n=len(view.notes)))
    for note in reversed(view.notes):
        st.markdown(
            f'<div class="boru-note"><b>{theme.esc(note.author)}</b> · '
            f"{note.created_at:%d.%m.%Y %H:%M} UTC<br/>{theme.esc(note.body)}</div>",
            unsafe_allow_html=True,
        )

with tab_history:
    st.caption(t("inv.history_hint"))
    st.dataframe(
        pd.DataFrame([h.model_dump() for h in view.history]).drop(columns=["id"]),
        hide_index=True,
        width="stretch",
        column_config={
            "changed_at": st.column_config.DatetimeColumn(
                t("col.when"), format="DD.MM.YYYY HH:mm:ss"
            )
        },
    )
