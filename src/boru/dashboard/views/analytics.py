"""Analytics: trends, sources, severity and detection frequency."""

from datetime import UTC, datetime, time, timedelta

import streamlit as st

from boru.dashboard import charts, data, theme, ui
from boru.storage.queries import EventFilter

ui.header("Analytics", "Trends across the loaded period. All times are UTC.")
if not ui.require_data():
    st.stop()

url = data.db_url()
lo, hi = data.bounds(url)
dates = st.date_input(
    "Date range (UTC)", value=(lo.date(), hi.date()), min_value=lo.date(), max_value=hi.date()
)
start_date, end_date = (
    dates if isinstance(dates, tuple) and len(dates) == 2 else (lo.date(), hi.date())
)
f = EventFilter(
    start=datetime.combine(start_date, time.min, tzinfo=UTC),
    end=datetime.combine(end_date, time.min, tzinfo=UTC) + timedelta(days=1),
)
events = data.events_frame(url, f)

left, right = st.columns(2, gap="large")
with left:
    st.subheader("Events per day by source")
    st.plotly_chart(charts.stacked_daily(events), width="stretch")
with right:
    st.subheader("Authentication failures by hour")
    st.caption("Darker = fewer. Bright cells outside office hours deserve a look.")
    st.plotly_chart(charts.failure_heatmap(events), width="stretch")

left, right = st.columns(2, gap="large")
with left:
    st.subheader("Top source IPs by failures")
    top = data.top_sources(url, f, 10)
    if top.empty:
        st.info("No source IPs in range.")
    else:
        st.plotly_chart(
            charts.horizontal_bars(
                top["source_ip"].tolist(), top["failures"].tolist(), hover="%{x} failed events"
            ),
            width="stretch",
        )
        with st.expander("Table view"):
            st.dataframe(top, hide_index=True, width="stretch")
with right:
    st.subheader("Event severity distribution")
    sev = events["severity"].value_counts().to_dict() if not events.empty else {}
    st.plotly_chart(charts.ordered_bars(sev, theme.SEVERITY_ORDER, title="events"), width="stretch")
    st.caption("Event-level severity describes single events; alert severity is separate.")

st.subheader("Detection frequency by rule")
rules = data.rules(url).sort_values("alerts", ascending=False)
st.plotly_chart(
    charts.horizontal_bars(
        [f"{r.rule_id} · {r.name}" for r in rules.itertuples()],
        rules["alerts"].tolist(),
        hover="%{x} alerts",
    ),
    width="stretch",
)
