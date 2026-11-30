"""BÖRÜ Insight visual identity: colours, CSS and the Plotly layout.

Colour decisions (validated with a CVD/contrast checker against the page surface):

- Sources (categorical): blue / aqua / amber. All three pairs stay distinguishable
  under protan, deutan and tritan simulation.
- Severity and priority (ordinal): ONE red hue stepped by lightness, low -> critical,
  plus a neutral grey for "info". Severity is ordered data, so it gets an ordered
  ramp, never a rainbow. Severity is always also written as text.
- Magnitude (heatmaps): single-hue blue ramp from the surface up to bright blue.
- The cyan accent is UI chrome only (navigation, focus, logo), never a data colour.
"""

from __future__ import annotations

import html
from pathlib import Path

import plotly.graph_objects as go

ASSETS = Path(__file__).parent / "assets"
LOGO_PATH = ASSETS / "logo.svg"
WORDMARK_PATH = ASSETS / "wordmark.svg"

BG = "#0b1220"
PANEL = "#111a2b"
BORDER = "#1f2b40"
GRID = "#1a2538"
TEXT = "#e6edf5"
MUTED = "#8fa1b8"
ACCENT = "#2cc5c5"

SOURCE_COLORS = {"auth": "#338ced", "firewall": "#d28e05", "web": "#00a888"}

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
SEVERITY_COLORS = {
    "info": "#5f7088",
    "low": "#93404c",
    "medium": "#c24a57",
    "high": "#ec6470",
    "critical": "#ffa3a9",
}
PRIORITY_ORDER = ["low", "medium", "high", "critical"]

STATUS_LABELS = {
    "new": "New",
    "investigating": "Investigating",
    "resolved": "Resolved",
    "false_positive": "False positive",
}

SEQUENTIAL_BLUE = [[0.0, "#122039"], [0.35, "#1757ac"], [0.7, "#338ced"], [1.0, "#9dc8f7"]]

FONT = "Inter, 'Segoe UI', system-ui, -apple-system, sans-serif"

CSS = f"""
<style>
  [data-testid="stSidebarHeader"] img, [data-testid="stLogo"] {{
    height: 3.2rem !important; max-width: 100%; }}
  .block-container {{ padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1400px; }}
  h1, h2, h3 {{ letter-spacing: 0.01em; }}
  h1 {{ font-weight: 650; }}
  [data-testid="stSidebar"] {{ border-right: 1px solid {BORDER}; }}
  .boru-kpi {{ background:{PANEL}; border:1px solid {BORDER}; border-radius:10px;
               padding:.85rem 1rem; height:100%; }}
  .boru-kpi .label {{ color:{MUTED}; font-size:.78rem; text-transform:uppercase;
                      letter-spacing:.08em; }}
  .boru-kpi .value {{ color:{TEXT}; font-size:1.9rem; font-weight:650; line-height:1.2;
                      font-variant-numeric: tabular-nums; }}
  .boru-kpi .hint {{ color:{MUTED}; font-size:.78rem; }}
  .boru-badge {{ display:inline-block; padding:.08rem .55rem; border-radius:999px;
                 font-size:.75rem; font-weight:600; border:1px solid {BORDER};
                 background:{PANEL}; color:{TEXT}; white-space:nowrap; }}
  .boru-badge .dot {{ display:inline-block; width:.55rem; height:.55rem; border-radius:50%;
                      margin-right:.35rem; vertical-align:middle; }}
  .boru-muted {{ color:{MUTED}; font-size:.85rem; }}
  .boru-note {{ border-left:3px solid {ACCENT}; padding:.15rem .8rem; margin:.4rem 0;
                color:{MUTED}; font-size:.85rem; }}
</style>
"""


def esc(value: object) -> str:
    """Escape untrusted text before it goes into HTML.

    Log content is attacker-controlled: a username or URL path could contain markup.
    Anything rendered with unsafe_allow_html must pass through this function.
    """
    return html.escape(str(value), quote=True)


def severity_badge(level: str) -> str:
    color = SEVERITY_COLORS.get(level, MUTED)
    return (
        f'<span class="boru-badge"><span class="dot" style="background:{color}"></span>'
        f"{esc(level)}</span>"
    )


def status_badge(status: str) -> str:
    return f'<span class="boru-badge">{esc(STATUS_LABELS.get(status, status))}</span>'


def kpi(label: str, value: object, hint: str = "") -> str:
    return (
        f'<div class="boru-kpi"><div class="label">{esc(label)}</div>'
        f'<div class="value">{esc(value)}</div><div class="hint">{esc(hint)}</div></div>'
    )


def style_figure(fig: go.Figure, *, height: int = 320, legend: bool = True) -> go.Figure:
    """Apply the shared chart anatomy: recessive grid, thin axes, readable hover."""
    fig.update_layout(
        height=height,
        margin={"l": 8, "r": 8, "t": 28, "b": 8},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"family": FONT, "color": TEXT, "size": 12},
        showlegend=legend,
        legend={
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.02,
            "x": 0,
            "title": None,
            "font": {"color": MUTED},
        },
        hoverlabel={"bgcolor": PANEL, "bordercolor": BORDER, "font": {"color": TEXT}},
        bargap=0.25,
    )
    axis = {
        "gridcolor": GRID,
        "zeroline": False,
        "linecolor": BORDER,
        "tickfont": {"color": MUTED},
        "title": {"font": {"color": MUTED}},
    }
    fig.update_xaxes(**axis)
    fig.update_yaxes(**axis)
    return fig
