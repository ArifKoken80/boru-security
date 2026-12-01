"""BÖRÜ Insight visual identity: colours, CSS and the Plotly layout.

Identity: the red and white of the Turkish flag on a neutral charcoal surface, with the
Asena (she-wolf) emblem. Flag red (#E30A17) is used for UI chrome only (navigation,
buttons, emblem, rules); it never encodes data.

Data colours (validated with a CVD/contrast checker against the #0e0f11 surface):

- Sources (categorical): blue / aqua / amber / white / dark grey. Every pair stays distinguishable
  under protan, deutan and tritan simulation and for normal vision. White (Windows) is
  and dark grey (syslog) are a deliberate, documented exception to the "chromatic hue" rule:
  they separate by lightness and are always drawn dashed / dotted with their own marker.
- Severity and priority (ordinal): one red hue stepped by lightness, low -> critical,
  plus a neutral grey for "info". Severity is always also written as text.
- Magnitude (heatmaps): single-hue blue ramp.
"""

from __future__ import annotations

import html
from pathlib import Path

import plotly.graph_objects as go

from boru.dashboard.i18n import t

ASSETS = Path(__file__).parent / "assets"
LOGO_PATH = ASSETS / "logo.svg"


def wordmark_path(lang: str) -> Path:
    return ASSETS / f"wordmark_{lang}.svg"


# Turkish flag colours (Türk Bayrağı Kanunu: red RGB 227,10,23 / white).
FLAG_RED = "#e30a17"
FLAG_WHITE = "#ffffff"

BG = "#0e0f11"
PANEL = "#17181b"
BORDER = "#2a2c31"
GRID = "#202227"
TEXT = "#f5f5f5"
MUTED = "#a3a6ad"
ACCENT = FLAG_RED

SOURCE_COLORS = {
    "auth": "#338ced",
    "firewall": "#d28e05",
    "web": "#00a888",
    "windows": "#e8e9eb",
    "syslog": "#6f7279",
}
# Secondary encoding for the two achromatic series (separated by lightness only).
SOURCE_DASH = {"windows": "dash", "syslog": "dot"}
SOURCE_SYMBOL = {"windows": "diamond", "syslog": "square"}

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
SEVERITY_COLORS = {
    "info": "#8a8d94",
    "low": "#93404c",
    "medium": "#c24a57",
    "high": "#ec6470",
    "critical": "#ffa3a9",
}
PRIORITY_ORDER = ["low", "medium", "high", "critical"]
STATUSES = ["new", "investigating", "resolved", "false_positive"]

SEQUENTIAL_BLUE = [[0.0, "#14202f"], [0.35, "#1757ac"], [0.7, "#338ced"], [1.0, "#9dc8f7"]]

FONT = "Inter, 'Segoe UI', system-ui, -apple-system, sans-serif"

CSS = f"""
<style>
  [data-testid="stSidebarHeader"] img, [data-testid="stLogo"] {{
    height: 3.4rem !important; max-width: 100%; }}
  .block-container {{ padding-top: 1.4rem; padding-bottom: 3rem; max-width: 1400px; }}
  /* A thin flag-red rule across the top of the page. */
  [data-testid="stAppViewContainer"] {{ border-top: 3px solid {FLAG_RED}; }}
  h1, h2, h3 {{ letter-spacing: 0.01em; }}
  h1 {{ font-weight: 700; }}
  h2, h3 {{ font-weight: 650; }}
  [data-testid="stSidebar"] {{ border-right: 1px solid {BORDER}; }}
  [data-testid="stSidebarNav"] a[aria-current="page"] {{
    border-left: 3px solid {FLAG_RED}; }}
  .boru-kpi {{ background:{PANEL}; border:1px solid {BORDER}; border-top:2px solid {FLAG_RED};
               border-radius:8px; padding:.85rem 1rem; height:100%; }}
  .boru-kpi .label {{ color:{MUTED}; font-size:.78rem; text-transform:uppercase;
                      letter-spacing:.08em; }}
  .boru-kpi .value {{ color:{TEXT}; font-size:1.9rem; font-weight:700; line-height:1.2;
                      font-variant-numeric: tabular-nums; }}
  .boru-kpi .hint {{ color:{MUTED}; font-size:.78rem; }}
  .boru-badge {{ display:inline-block; padding:.08rem .55rem; border-radius:999px;
                 font-size:.75rem; font-weight:600; border:1px solid {BORDER};
                 background:{PANEL}; color:{TEXT}; white-space:nowrap; }}
  .boru-badge .dot {{ display:inline-block; width:.55rem; height:.55rem; border-radius:50%;
                      margin-right:.35rem; vertical-align:middle; }}
  .boru-muted {{ color:{MUTED}; font-size:.85rem; }}
  .boru-note {{ border-left:3px solid {FLAG_RED}; padding:.15rem .8rem; margin:.4rem 0;
                color:{MUTED}; font-size:.85rem; }}
</style>
"""


def esc(value: object) -> str:
    """Escape untrusted text before it goes into HTML.

    Log content is attacker-controlled: a username or URL path could contain markup.
    Anything rendered with unsafe_allow_html must pass through this function.
    """
    return html.escape(str(value), quote=True)


def severity_label(level: str) -> str:
    return t(f"sev.{level}") if level in SEVERITY_COLORS else level


def status_label(status: str) -> str:
    return t(f"status.{status}") if status in STATUSES else status


def severity_badge(level: str) -> str:
    color = SEVERITY_COLORS.get(level, MUTED)
    return (
        f'<span class="boru-badge"><span class="dot" style="background:{color}"></span>'
        f"{esc(severity_label(level))}</span>"
    )


def status_badge(status: str) -> str:
    return f'<span class="boru-badge">{esc(status_label(status))}</span>'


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
