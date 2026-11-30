"""Events: search, filter and inspect normalized events."""

from datetime import UTC, datetime, time, timedelta

import streamlit as st

from boru.dashboard import data, ui
from boru.models.event import EventType
from boru.storage.queries import EventFilter

PAGE_SIZE = 100

ui.header("Events", "Search and filter normalized events. All times are UTC.")
if not ui.require_data():
    st.stop()

url = data.db_url()
lo, hi = data.bounds(url)

with st.container(border=True):
    c1, c2, c3 = st.columns([2, 2, 3])
    dates = c1.date_input(
        "Date range (UTC)", value=(lo.date(), hi.date()), min_value=lo.date(), max_value=hi.date()
    )
    sources = c2.multiselect("Source", ["auth", "firewall", "web"])
    types = c3.multiselect("Event type", [t.value for t in EventType if t is not EventType.UNKNOWN])
    c4, c5, c6 = st.columns([2, 2, 3])
    ip = c4.text_input("Source IP", placeholder="e.g. 203.0.113.45").strip() or None
    user = c5.text_input("Username", placeholder="e.g. svc.backup").strip() or None
    search = c6.text_input("Search description", placeholder="e.g. domain admins").strip() or None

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
top[0].markdown(f"**{total:,}** matching events · newest first")
page = top[1].number_input("Page", min_value=1, max_value=pages, value=1, step=1)
df, _ = data.events_page(url, f, PAGE_SIZE, (page - 1) * PAGE_SIZE)

if df.empty:
    st.info("No events match these filters.")
    st.stop()

selection = st.dataframe(
    df[["timestamp", "source", "event_type", "severity", "source_ip", "username", "description"]],
    hide_index=True,
    width="stretch",
    height=420,
    on_select="rerun",
    selection_mode="single-row",
    key="events_table",
    column_config={
        "timestamp": st.column_config.DatetimeColumn("Time (UTC)", format="YYYY-MM-DD HH:mm:ss"),
        "event_type": "Type",
        "source_ip": "Source IP",
        "description": st.column_config.TextColumn("Description", width="large"),
    },
)
st.caption(f"Page {page} of {pages}. Select a row to see the raw event and its provenance.")

rows = selection.selection.rows if selection else []
if rows:
    event = df.iloc[rows[0]]
    st.subheader("Event details")
    a, b = st.columns(2)
    with a:
        st.markdown(f"**{event['event_type']}** · `{event['event_id']}`")
        st.markdown(event["description"])
        st.markdown("**Provenance**")
        st.json(event["provenance"])
        if event["metadata"]:
            st.markdown("**Metadata**")
            st.json(event["metadata"])
    with b:
        st.markdown("**Raw event (as ingested)**")
        st.json(event["raw_event"])
