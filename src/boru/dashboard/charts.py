"""Chart builders. Each returns a styled Plotly figure.

Mark conventions: 2px lines, >= 8px markers, thin bars with a 2px surface gap,
recessive grid, legend for >= 2 series, hover on every mark, one y-axis per chart.
"""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go

from boru.dashboard import theme
from boru.models.risk import RiskScore


def _empty(message: str, height: int = 260) -> go.Figure:
    fig = go.Figure()
    fig.add_annotation(text=message, showarrow=False, font={"color": theme.MUTED})
    fig.update_xaxes(visible=False)
    fig.update_yaxes(visible=False)
    return theme.style_figure(fig, height=height, legend=False)


def event_volume(df: pd.DataFrame, freq: str = "h", height: int = 300) -> go.Figure:
    """Event counts per time bucket, one line per log source."""
    if df.empty:
        return _empty("No events in range")
    counts = (
        df.groupby([pd.Grouper(key="timestamp", freq=freq), "source"]).size().unstack(fill_value=0)
    )
    fig = go.Figure()
    for source in [s for s in theme.SOURCE_COLORS if s in counts.columns]:
        fig.add_trace(
            go.Scatter(
                x=counts.index,
                y=counts[source],
                name=source,
                mode="lines",
                line={"width": 2, "color": theme.SOURCE_COLORS[source]},
                hovertemplate=f"<b>{source}</b> %{{y}} events<extra></extra>",
            )
        )
    fig.update_layout(hovermode="x unified")
    fig.update_yaxes(title="events", rangemode="tozero")
    return theme.style_figure(fig, height=height)


def stacked_daily(df: pd.DataFrame, height: int = 300) -> go.Figure:
    if df.empty:
        return _empty("No events in range")
    counts = df.groupby([pd.Grouper(key="timestamp", freq="D"), "source"]).size().unstack(0)
    counts = counts.T.fillna(0)
    fig = go.Figure()
    for source in [s for s in theme.SOURCE_COLORS if s in counts.columns]:
        fig.add_trace(
            go.Bar(
                x=counts.index,
                y=counts[source],
                name=source,
                marker={
                    "color": theme.SOURCE_COLORS[source],
                    "line": {"color": theme.BG, "width": 2},
                },
                hovertemplate=f"<b>{source}</b> %{{x|%a %d %b}}: %{{y}} events<extra></extra>",
            )
        )
    fig.update_layout(barmode="stack", legend={"traceorder": "normal"})
    fig.update_yaxes(title="events per day")
    return theme.style_figure(fig, height=height)


def ordered_bars(
    counts: dict[str, int], order: list[str], *, height: int = 260, title: str = ""
) -> go.Figure:
    """Bars for an ordinal category (severity / priority), labelled on the axis."""
    labels = [k for k in order if counts.get(k)]
    if not labels:
        return _empty("Nothing to show", height)
    fig = go.Figure(
        go.Bar(
            x=labels,
            y=[counts[k] for k in labels],
            marker={
                "color": [theme.SEVERITY_COLORS[k] for k in labels],
                "line": {"color": theme.BG, "width": 2},
            },
            text=[counts[k] for k in labels],
            textposition="outside",
            cliponaxis=False,
            hovertemplate="%{x}: %{y}<extra></extra>",
        )
    )
    fig.update_yaxes(title=title, rangemode="tozero", showticklabels=False)
    return theme.style_figure(fig, height=height, legend=False)


def horizontal_bars(
    labels: list[str], values: list[float], *, height: int | None = None, hover: str = "%{x}"
) -> go.Figure:
    if not labels:
        return _empty("Nothing to show")
    fig = go.Figure(
        go.Bar(
            y=labels,
            x=values,
            orientation="h",
            marker={"color": "#338ced", "line": {"color": theme.BG, "width": 2}},
            text=values,
            textposition="outside",
            cliponaxis=False,
            hovertemplate=f"%{{y}}: {hover}<extra></extra>",
        )
    )
    fig.update_yaxes(autorange="reversed")
    fig.update_xaxes(rangemode="tozero")
    return theme.style_figure(fig, height=height or max(200, 34 * len(labels) + 60), legend=False)


def failure_heatmap(df: pd.DataFrame, height: int = 300) -> go.Figure:
    """Authentication failures by day (rows) and hour of day (columns)."""
    failures = df[df["event_type"] == "auth.login.failure"] if not df.empty else df
    if failures.empty:
        return _empty("No authentication failures in range")
    grid = (
        failures.assign(
            day=failures["timestamp"].dt.strftime("%a %d %b"), hour=failures["timestamp"].dt.hour
        )
        .pivot_table(
            index="day", columns="hour", values="event_type", aggfunc="count", fill_value=0
        )
        .reindex(columns=range(24), fill_value=0)
    )
    # Show every day in the range, including days without failures, so the time axis is honest.
    days = pd.date_range(
        df["timestamp"].min().normalize(), df["timestamp"].max().normalize(), freq="D"
    )
    grid = grid.reindex([d.strftime("%a %d %b") for d in days], fill_value=0)
    fig = go.Figure(
        go.Heatmap(
            z=grid.values,
            x=[f"{h:02d}" for h in grid.columns],
            y=grid.index,
            colorscale=theme.SEQUENTIAL_BLUE,
            xgap=2,
            ygap=2,
            colorbar={
                "title": {"text": "failures", "font": {"color": theme.MUTED}},
                "tickfont": {"color": theme.MUTED},
                "outlinewidth": 0,
            },
            hovertemplate="%{y} %{x}:00 UTC: %{z} failures<extra></extra>",
        )
    )
    fig.update_xaxes(title="hour of day (UTC)", showgrid=False)
    fig.update_yaxes(showgrid=False)
    return theme.style_figure(fig, height=height, legend=False)


def risk_breakdown(risk: RiskScore, height: int = 300) -> go.Figure:
    """Points earned (filled) against the maximum weight (track) for each factor."""
    factors = list(risk.factors)
    names = [f.name.replace("_", " ") for f in factors]
    fig = go.Figure()
    fig.add_trace(
        go.Bar(
            y=names,
            x=[f.weight for f in factors],
            orientation="h",
            marker={"color": theme.BORDER},
            name="max weight",
            hoverinfo="skip",
        )
    )
    fig.add_trace(
        go.Bar(
            y=names,
            x=[f.points for f in factors],
            orientation="h",
            marker={"color": "#338ced"},
            name="points",
            text=[f"{f.points:g} / {f.weight:g}" for f in factors],
            textposition="outside",
            cliponaxis=False,
            customdata=[f.explanation for f in factors],
            hovertemplate="<b>%{y}</b><br>%{x} points<br>%{customdata}<extra></extra>",
        )
    )
    fig.update_layout(barmode="overlay", bargap=0.35)
    fig.update_yaxes(autorange="reversed")
    fig.update_xaxes(range=[0, max(f.weight for f in factors) * 1.25], title="points")
    return theme.style_figure(fig, height=height)


def incident_timeline(events: pd.DataFrame, alerts: pd.DataFrame, height: int = 340) -> go.Figure:
    """Related events over time by type, with alert detection times marked."""
    if events.empty:
        return _empty("No related events")
    fig = go.Figure()
    for source in [s for s in theme.SOURCE_COLORS if s in set(events["source"])]:
        part = events[events["source"] == source]
        fig.add_trace(
            go.Scatter(
                x=part["timestamp"],
                y=part["event_type"],
                mode="markers",
                name=source,
                marker={
                    "size": 9,
                    "color": theme.SOURCE_COLORS[source],
                    "line": {"color": theme.BG, "width": 2},
                },
                customdata=part["description"],
                hovertemplate="%{x|%H:%M:%S}<br>%{customdata}<extra></extra>",
            )
        )
    # Alerts detected at the same instant share one marker and one label; separate labels
    # would be drawn on top of each other and become unreadable.
    if not alerts.empty:
        for detected_at, group in alerts.groupby("detected_at", sort=True):
            fig.add_vline(x=detected_at, line={"color": theme.MUTED, "width": 1, "dash": "dot"})
            fig.add_annotation(
                x=detected_at,
                y=1.0,
                yref="paper",
                text=" · ".join(sorted(group["rule_id"])),
                showarrow=False,
                font={"color": theme.MUTED, "size": 10},
                yanchor="bottom",
                xanchor="right",
            )
    fig.update_layout(margin={"t": 40})
    return theme.style_figure(fig, height=height)
