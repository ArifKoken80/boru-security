"""Events: search, filter and inspect normalized events."""

from datetime import UTC, datetime, time, timedelta

import streamlit as st

from boru.dashboard import data, theme, ui
from boru.dashboard.i18n import fmt_int, t
from boru.ingestion import KNOWN_SOURCES
from boru.models.event import EventType
from boru.storage.queries import EventFilter

PAGE_SIZE = 100

ui.header("events.title", "events.subtitle")
if not ui.require_data():
    st.stop()
user = ui.require_login()

url = data.db_url()
lo, hi = data.bounds(url)

with st.container(border=True):
    c1, c2, c3 = st.columns([2, 2, 3])
    dates = c1.date_input(
        t("common.date_range"),
        value=(lo.date(), hi.date()),
        min_value=lo.date(),
        max_value=hi.date(),
        format="DD.MM.YYYY",
    )
    sources = c2.multiselect(t("events.source"), sorted(KNOWN_SOURCES))
    types = c3.multiselect(
        t("events.type"), [et.value for et in EventType if et is not EventType.UNKNOWN]
    )
    c4, c5, c6 = st.columns([2, 2, 3])
    ip = c4.text_input(t("events.ip"), placeholder="203.0.113.45").strip() or None
    user = c5.text_input(t("events.user"), placeholder="svc.backup").strip() or None
    search = c6.text_input(t("events.search"), placeholder="domain admins").strip() or None

start_date, end_date = (
    dates if isinstance(dates, tuple) and len(dates) == 2 else (lo.date(), hi.date())
)
f = EventFilter(
    start=datetime.combine(start_date, time.min, tzinfo=UTC),
    end=datetime.combine(end_date, time.min, tzinfo=UTC) + timedelta(days=1),
    sources=tuple(sources),
    event_types=tuple(types),
    source_ip=ip,
    username=user,
    search=search,
)

_, total = data.events_page(url, f, 1, 0)
pages = max(1, -(-total // PAGE_SIZE))
top = st.columns([3, 1])
top[0].markdown(t("events.matching", n=fmt_int(total)))
page = top[1].number_input(t("events.page"), min_value=1, max_value=pages, value=1, step=1)
df, _ = data.events_page(url, f, PAGE_SIZE, (page - 1) * PAGE_SIZE)

if df.empty:
    st.info(t("events.none"))
    st.stop()

table = df.assign(severity=df["severity"].map(theme.severity_label))
selection = st.dataframe(
    table[
        ["timestamp", "source", "event_type", "severity", "source_ip", "username", "description"]
    ],
    hide_index=True,
    width="stretch",
    height=420,
    on_select="rerun",
    selection_mode="single-row",
    key="events_table",
    column_config={
        "timestamp": st.column_config.DatetimeColumn(t("col.time"), format="DD.MM.YYYY HH:mm:ss"),
        "source": t("col.source"),
        "event_type": t("col.type"),
        "severity": t("col.severity"),
        "source_ip": t("col.source_ip"),
        "username": t("col.username"),
        "description": st.column_config.TextColumn(t("col.description"), width="large"),
    },
)
st.caption(t("events.page_hint", page=page, pages=pages))

rows = selection.selection.rows if selection else []
if rows:
    event = df.iloc[rows[0]]
    st.subheader(t("events.details"))
    a, b = st.columns(2)
    with a:
        st.markdown(f"**{event['event_type']}** · `{event['event_id']}`")
        st.text(event["description"])
        st.markdown(f"**{t('events.provenance')}**")
        st.json(event["provenance"])
        if event["metadata"]:
            st.markdown(f"**{t('events.metadata')}**")
            st.json(event["metadata"])
    with b:
        st.markdown(f"**{t('events.raw')}**")
        st.json(event["raw_event"])
