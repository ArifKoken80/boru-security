"""Render reports as Markdown, self-contained HTML, or JSON.

Security: report text includes log-derived values (usernames, URLs, descriptions),
which are attacker-controlled. HTML output escapes every dynamic value with
``html.escape``; Markdown output escapes characters that would break tables or
inject markup. No external resources are referenced by the HTML (no CDN, no fonts),
so a report can be opened offline and leaks nothing when viewed.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Iterable, Sequence
from pathlib import Path

from boru.reporting.builder import IncidentReport, SummaryReport

Report = IncidentReport | SummaryReport

_LOGO = (Path(__file__).parents[1] / "dashboard" / "assets" / "logo.svg").read_text(
    encoding="utf-8"
)
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>|#])")


def md(value: object) -> str:
    """Escape a value for inline Markdown (also safe inside table cells)."""
    text = str(value if value is not None else "—").replace("\r", " ").replace("\n", " ")
    return _MD_SPECIAL.sub(r"\\\1", text)


def h(value: object) -> str:
    return html.escape(str(value if value is not None else "—"), quote=True)


def _ts(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else "—"


def _md_table(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(md(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


# ---- Markdown ---------------------------------------------------------------------------


def render_markdown(report: Report) -> str:
    return _md_incident(report) if isinstance(report, IncidentReport) else _md_summary(report)


def _md_incident(r: IncidentReport) -> str:
    inc, risk, inv = r.incident, r.risk, r.investigation
    lines = [
        f"# BÖRÜ Incident Report: {md(inc.title)}",
        "",
        f"*{md(r.scope_statement)}*",
        "",
        _md_table(
            ["Field", "Value"],
            [
                ["Incident ID", inc.incident_id],
                ["Risk score", f"{risk.score:g}/100 ({risk.priority} priority)"],
                ["Highest alert severity", inc.severity.value],
                ["Investigation status", inv.status.value],
                ["Assignee", inv.assignee or "—"],
                ["Activity window", f"{_ts(inc.first_seen)} → {_ts(inc.last_seen)}"],
                ["Source IPs", ", ".join(inc.source_ips) or "—"],
                ["Accounts", ", ".join(inc.usernames) or "—"],
                ["Generated", f"{_ts(r.generated_at)} by {r.generated_by} (BÖRÜ {r.boru_version})"],
            ],
        ),
        "",
        "## Summary",
        "",
        md(inc.summary),
        "",
    ]
    if inc.links:
        lines += ["**Correlation links**", ""]
        lines += [f"- {md(link.explanation)}" for link in inc.links]
        lines.append("")
    if inv.resolution:
        lines += ["## Resolution", "", md(inv.resolution), ""]

    lines += [
        "## Risk assessment",
        "",
        md(risk.summary),
        "",
        _md_table(
            ["Factor", "Observed", "Points", "Weight", "Explanation"],
            [
                [f.name, f.raw_value, f"{f.points:g}", f"{f.weight:g}", f.explanation]
                for f in risk.factors
            ],
        ),
        "",
        f"> {md(r.risk_disclaimer)}",
        "",
        "## Alerts",
        "",
    ]
    for a in r.alerts:
        lines += [
            f"### {md(a.rule_id)}: {md(a.rule_name)} ({a.severity.value})",
            "",
            f"- **Detected:** {_ts(a.detected_at)}",
            f"- **Entity:** {md(a.entity_type)} = {md(a.entity_value)}",
            f"- **MITRE ATT&CK:** {md(', '.join(a.mitre_attack))}",
            f"- **Why it fired:** {md(a.reason)}",
            "",
            "Recommended investigation steps:",
            "",
            *[f"1. {md(step)}" for step in a.recommended_actions],
            "",
            "<details><summary>Evidence</summary>",
            "",
            "```json",
            json.dumps(a.evidence, indent=2, ensure_ascii=False).replace("```", "'''"),
            "```",
            "",
            "</details>",
            "",
        ]

    lines += ["## Timeline of related events", ""]
    if r.events_truncated:
        lines += [f"*Showing the first {len(r.events)} of {r.total_events} events.*", ""]
    lines += [
        _md_table(
            ["Time (UTC)", "Type", "Source IP", "Account", "Description", "Origin"],
            [
                [
                    e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                    e.event_type.value,
                    e.source_ip,
                    e.username,
                    e.description,
                    f"{e.provenance.source_file}:{e.provenance.location}",
                ]
                for e in r.events
            ],
        ),
        "",
        "## Investigation",
        "",
    ]
    if inv.notes:
        lines += ["**Notes**", ""]
        lines += [f"- {_ts(n.created_at)}, **{md(n.author)}**: {md(n.body)}" for n in inv.notes]
        lines.append("")
    lines += [
        "**Audit history**",
        "",
        _md_table(
            ["When", "Actor", "Action", "Change", "Comment"],
            [
                [
                    _ts(x.changed_at),
                    x.actor,
                    x.action,
                    f"{x.old_value or ''} → {x.new_value}" if x.new_value else "",
                    x.comment or "",
                ]
                for x in inv.history
            ],
        ),
        "",
    ]
    return "\n".join(lines)


def _md_summary(r: SummaryReport) -> str:
    def counts(d: dict[str, int]) -> str:
        return ", ".join(f"{k}: {v}" for k, v in sorted(d.items())) or "—"

    return "\n".join(
        [
            "# BÖRÜ Detection Summary",
            "",
            f"*{md(r.scope_statement)}*",
            "",
            _md_table(
                ["Metric", "Value"],
                [
                    ["Period", f"{_ts(r.period_start)} → {_ts(r.period_end)}"],
                    ["Events analysed", f"{r.total_events:,}"],
                    ["Alerts", r.total_alerts],
                    ["Alerts by severity", counts(r.alerts_by_severity)],
                    ["Incidents", len(r.incidents)],
                    ["Incidents by priority", counts(r.incidents_by_priority)],
                    ["Incidents by status", counts(r.incidents_by_status)],
                    ["Generated", f"{_ts(r.generated_at)} by {r.generated_by}"],
                ],
            ),
            "",
            "## Incidents by risk",
            "",
            _md_table(
                ["Risk", "Priority", "Status", "Alerts", "First seen", "Title", "ID"],
                [
                    [
                        f"{i.risk_score:g}",
                        i.risk_priority,
                        i.status,
                        i.alert_count,
                        _ts(i.first_seen),
                        i.title,
                        i.incident_id,
                    ]
                    for i in r.incidents
                ],
            ),
            "",
            "## Detection frequency by rule",
            "",
            _md_table(
                ["Rule", "Name", "Kind", "Alerts"],
                [[x.rule_id, x.name, x.kind, x.alerts] for x in r.rules],
            ),
            "",
            "## Top source IPs by failed events",
            "",
            _md_table(
                ["Source IP", "Events", "Failures", "Accounts"],
                [
                    [s["source_ip"], s["events"], s["failures"], s["accounts"]]
                    for s in r.top_sources
                ],
            ),
            "",
            f"> {md(r.risk_disclaimer)}",
            "",
        ]
    )


# ---- HTML -------------------------------------------------------------------------------

_CSS = """
:root { --bg:#ffffff; --fg:#141a24; --muted:#5b6678; --line:#d9dee7; --panel:#f4f6f9;
        --accent:#118a8a; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#0b1220; --fg:#e6edf5; --muted:#8fa1b8; --line:#1f2b40; --panel:#111a2b;
          --accent:#2cc5c5; } }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--fg);
       font:14px/1.55 "Segoe UI", system-ui, -apple-system, sans-serif; }
main { max-width:1000px; margin:0 auto; padding:32px 20px 64px; }
header { display:flex; gap:14px; align-items:center; border-bottom:2px solid var(--accent);
         padding-bottom:14px; margin-bottom:18px; }
header svg { width:52px; height:52px; flex:none; }
header .brand { font-weight:700; letter-spacing:.18em; }
header .tag { color:var(--muted); font-size:12px; letter-spacing:.12em; text-transform:uppercase; }
h1 { font-size:22px; margin:6px 0 4px; }
h2 { font-size:17px; margin:28px 0 8px; border-bottom:1px solid var(--line); padding-bottom:4px; }
h3 { font-size:15px; margin:18px 0 6px; }
.scope { color:var(--muted); font-style:italic; }
table { border-collapse:collapse; width:100%; margin:8px 0; font-size:13px; }
th, td { border:1px solid var(--line); padding:5px 8px; text-align:left; vertical-align:top;
         overflow-wrap:anywhere; }
th { background:var(--panel); font-weight:600; }
.num { text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:10px 14px;
        margin:10px 0; }
.note { border-left:3px solid var(--accent); padding:4px 12px; color:var(--muted); margin:10px 0; }
code, pre { font-family: ui-monospace, Consolas, monospace; font-size:12px; }
pre { background:var(--panel); border:1px solid var(--line); padding:8px; overflow-x:auto;
      white-space:pre-wrap; }
.meter { display:inline-block; width:120px; height:8px; background:var(--line); border-radius:4px;
         vertical-align:middle; margin-right:6px; }
.meter > span { display:block; height:100%; background:var(--accent); border-radius:4px; }
@media print {
  body { background:#fff; color:#000; } main { padding:0; } .card { break-inside:avoid; } }
"""


def _html_table(headers: Sequence[str], rows: Iterable[Sequence[object]], numeric=()) -> str:
    head = "".join(f"<th>{h(x)}</th>" for x in headers)
    body = "".join(
        "<tr>"
        + "".join(
            f'<td class="num">{h(c)}</td>' if i in numeric else f"<td>{h(c)}</td>"
            for i, c in enumerate(row)
        )
        + "</tr>"
        for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _page(title: str, body: str, scope: str) -> str:
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        # No scripts, no external requests: a strict CSP documents and enforces that.
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; img-src data:\">"
        f"<title>{h(title)}</title><style>{_CSS}</style></head><body><main>"
        f'<header>{_LOGO}<div><div class="brand">BÖRÜ</div>'
        '<div class="tag">Observe · Detect · Protect</div></div></header>'
        f'<p class="scope">{h(scope)}</p>{body}</main></body></html>\n'
    )


def render_html(report: Report) -> str:
    return _html_incident(report) if isinstance(report, IncidentReport) else _html_summary(report)


def _html_incident(r: IncidentReport) -> str:
    inc, risk, inv = r.incident, r.risk, r.investigation
    parts = [
        f"<h1>{h(inc.title)}</h1>",
        _html_table(
            ["Field", "Value"],
            [
                ["Incident ID", inc.incident_id],
                ["Risk score", f"{risk.score:g}/100 ({risk.priority} priority)"],
                ["Highest alert severity", inc.severity.value],
                ["Investigation status", inv.status.value],
                ["Assignee", inv.assignee or "—"],
                ["Activity window", f"{_ts(inc.first_seen)} → {_ts(inc.last_seen)}"],
                ["Source IPs", ", ".join(inc.source_ips) or "—"],
                ["Accounts", ", ".join(inc.usernames) or "—"],
                ["Generated", f"{_ts(r.generated_at)} by {r.generated_by} (BÖRÜ {r.boru_version})"],
            ],
        ),
        "<h2>Summary</h2>",
        f"<p>{h(inc.summary)}</p>",
    ]
    if inc.links:
        parts.append("<ul>" + "".join(f"<li>{h(x.explanation)}</li>" for x in inc.links) + "</ul>")
    if inv.resolution:
        parts += ["<h2>Resolution</h2>", f'<div class="card">{h(inv.resolution)}</div>']

    rows = []
    for f in risk.factors:
        pct = 0 if f.weight == 0 else round(100 * f.points / f.weight)
        meter = f'<span class="meter"><span style="width:{pct}%"></span></span>'
        rows.append(
            f"<tr><td>{h(f.name)}</td><td>{h(f.raw_value)}</td>"
            f'<td class="num">{meter}{f.points:g} / {f.weight:g}</td>'
            f"<td>{h(f.explanation)}</td></tr>"
        )
    parts += [
        "<h2>Risk assessment</h2>",
        f"<p>{h(risk.summary)}</p>",
        "<table><thead><tr><th>Factor</th><th>Observed</th><th>Points</th><th>Explanation</th>"
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table>",
        f'<p class="note">{h(r.risk_disclaimer)}</p>',
        "<h2>Alerts</h2>",
    ]
    for a in r.alerts:
        steps = "".join(f"<li>{h(s)}</li>" for s in a.recommended_actions)
        evidence = h(json.dumps(a.evidence, indent=2, ensure_ascii=False))
        parts.append(
            f'<div class="card"><h3>{h(a.rule_id)}: {h(a.rule_name)} ({h(a.severity.value)})</h3>'
            f"<p><b>Detected:</b> {_ts(a.detected_at)} · <b>Entity:</b> {h(a.entity_type)} = "
            f"{h(a.entity_value)} · <b>ATT&amp;CK:</b> {h(', '.join(a.mitre_attack))}</p>"
            f"<p><b>Why it fired:</b> {h(a.reason)}</p>"
            f"<p><b>Recommended investigation steps</b></p><ol>{steps}</ol>"
            f"<details><summary>Evidence</summary><pre>{evidence}</pre></details></div>"
        )
    parts.append("<h2>Timeline of related events</h2>")
    if r.events_truncated:
        parts.append(f'<p class="note">Showing the first {len(r.events)} of {r.total_events}.</p>')
    parts.append(
        _html_table(
            ["Time (UTC)", "Type", "Source IP", "Account", "Description", "Origin"],
            [
                [
                    e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                    e.event_type.value,
                    e.source_ip,
                    e.username,
                    e.description,
                    f"{e.provenance.source_file}:{e.provenance.location}",
                ]
                for e in r.events
            ],
        )
    )
    parts.append("<h2>Investigation</h2>")
    for n in inv.notes:
        parts.append(
            f'<div class="note"><b>{h(n.author)}</b> · {_ts(n.created_at)}<br>{h(n.body)}</div>'
        )
    parts.append(
        _html_table(
            ["When", "Actor", "Action", "Change", "Comment"],
            [
                [
                    _ts(x.changed_at),
                    x.actor,
                    x.action,
                    f"{x.old_value or ''} → {x.new_value}" if x.new_value else "",
                    x.comment or "",
                ]
                for x in inv.history
            ],
        )
    )
    return _page(f"BÖRÜ Incident Report: {inc.title}", "".join(parts), r.scope_statement)


def _html_summary(r: SummaryReport) -> str:
    def counts(d: dict[str, int]) -> str:
        return ", ".join(f"{k}: {v}" for k, v in sorted(d.items())) or "—"

    body = "".join(
        [
            "<h1>Detection Summary</h1>",
            _html_table(
                ["Metric", "Value"],
                [
                    ["Period", f"{_ts(r.period_start)} → {_ts(r.period_end)}"],
                    ["Events analysed", f"{r.total_events:,}"],
                    ["Alerts", r.total_alerts],
                    ["Alerts by severity", counts(r.alerts_by_severity)],
                    ["Incidents", len(r.incidents)],
                    ["Incidents by priority", counts(r.incidents_by_priority)],
                    ["Incidents by status", counts(r.incidents_by_status)],
                    ["Generated", f"{_ts(r.generated_at)} by {r.generated_by}"],
                ],
            ),
            "<h2>Incidents by risk</h2>",
            _html_table(
                ["Risk", "Priority", "Status", "Alerts", "First seen", "Title"],
                [
                    [
                        f"{i.risk_score:g}",
                        i.risk_priority,
                        i.status,
                        i.alert_count,
                        _ts(i.first_seen),
                        i.title,
                    ]
                    for i in r.incidents
                ],
                numeric=(0, 3),
            ),
            "<h2>Detection frequency by rule</h2>",
            _html_table(
                ["Rule", "Name", "Kind", "Alerts"],
                [[x.rule_id, x.name, x.kind, x.alerts] for x in r.rules],
                numeric=(3,),
            ),
            "<h2>Top source IPs by failed events</h2>",
            _html_table(
                ["Source IP", "Events", "Failures", "Accounts"],
                [
                    [s["source_ip"], s["events"], s["failures"], s["accounts"]]
                    for s in r.top_sources
                ],
                numeric=(1, 2, 3),
            ),
            f'<p class="note">{h(r.risk_disclaimer)}</p>',
        ]
    )
    return _page("BÖRÜ Detection Summary", body, r.scope_statement)


# ---- JSON -------------------------------------------------------------------------------


def render_json(report: Report) -> str:
    return report.model_dump_json(indent=2) + "\n"


RENDERERS = {"md": render_markdown, "html": render_html, "json": render_json}
MEDIA_TYPES = {"md": "text/markdown", "html": "text/html", "json": "application/json"}
