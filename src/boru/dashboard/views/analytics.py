"""Analytics: trends, sources, severity and detection frequency."""

from datetime import UTC, datetime, time, timedelta

import streamlit as st

from boru.dashboard import charts, data, theme, ui
from boru.dashboard.i18n import t
from boru.storage.queries import EventFilter

ui.header("analytics.title", "analytics.subtitle")
if not ui.require_data():
    st.stop()
user = ui.require_login()

url = data.db_url()
lo, hi = data.bounds(url)
dates = st.date_input(
    t("common.date_range"),
    value=(lo.date(), hi.date()),
    min_value=lo.date(),
    max_value=hi.date(),
    format="DD.MM.YYYY",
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
    st.subheader(t("analytics.daily"))
    st.plotly_chart(charts.stacked_daily(events), width="stretch")
with right:
    st.subheader(t("analytics.heatmap"))
    st.caption(t("analytics.heatmap_hint"))
    st.plotly_chart(charts.failure_heatmap(events), width="stretch")

left, right = st.columns(2, gap="large")
with left:
    st.subheader(t("analytics.top_ips"))
    top = data.top_sources(url, f, 10)
    if top.empty:
        st.info(t("analytics.no_ips"))
    else:
        st.plotly_chart(
            charts.horizontal_bars(
                top["source_ip"].tolist(),
                top["failures"].tolist(),
                hover=f"%{{x}} {t('chart.failed_events')}",
            ),
            width="stretch",
        )
        with st.expander(t("common.table_view")):
            st.dataframe(top, hide_index=True, width="stretch")
with right:
    st.subheader(t("analytics.severity"))
    sev = events["severity"].value_counts().to_dict() if not events.empty else {}
    st.plotly_chart(
        charts.ordered_bars(sev, theme.SEVERITY_ORDER, title=t("chart.events")), width="stretch"
    )
    st.caption(t("analytics.severity_hint"))

st.subheader(t("analytics.rules"))
rules = data.rules(url).sort_values("alerts", ascending=False)
st.plotly_chart(
    charts.horizontal_bars(
        [f"{r.rule_id} · {r.name}" for r in rules.itertuples()],
        rules["alerts"].tolist(),
        hover=f"%{{x}} {t('chart.alerts')}",
    ),
    width="stretch",
)
