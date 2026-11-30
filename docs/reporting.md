# Reporting (BÖRÜ Report)

BÖRÜ produces two kinds of reports in three formats.

| Kind | Content |
|---|---|
| **Incident** | Summary and correlation links, resolution, risk assessment with every factor, each alert (reason, evidence, recommended steps, ATT&CK), a timeline of related events with provenance (`file:line`), analyst notes and the full audit history |
| **Summary** | Period, event/alert/incident counts, breakdowns by severity, priority and status, incidents ordered by risk, rule frequency, top source IPs |

| Format | Use |
|---|---|
| `md` | Paste into a ticket, wiki or pull request |
| `html` | A single self-contained file: open offline, print, or attach |
| `json` | Machine-readable: feed another tool |

Examples generated from the synthetic sample data are in [`docs/examples/`](examples/).

## Usage

```bash
uv run boru report incident inc_2ff6 --format html      # unique ID prefix is enough
uv run boru report summary --format md --author analyst.a
uv run boru report list                                  # stored reports
uv run boru report get 3 --out copy.md                   # export a stored report again
```

Files go to `reports/` (git-ignored) unless `--out` is given. In the dashboard, the
**Reports** page generates, previews and downloads reports, and lists earlier ones.

Every generated report is stored in the `reports` table (kind, format, author, time,
content). The table is a record of what was communicated, and when.

## Design

```
database ─► builder (IncidentReport / SummaryReport models) ─► renderer (md | html | json)
```

Building and rendering are separate, so adding a format (e.g. PDF) means adding one
renderer. The builder never formats text and the renderers never query the database.

## Security of report output

Report content includes values that come from logs (usernames, URL paths, event
descriptions). An attacker who can write to a log source controls those values, so
the report itself must not become an attack vector.

- **HTML:** every dynamic value is escaped with `html.escape`. The document carries a
  Content-Security-Policy (`default-src 'none'; style-src 'unsafe-inline'; img-src data:`).
  It contains no scripts and makes no network requests, so opening a report cannot
  run code or leak that it was opened.
- **Markdown:** characters that create markup or break tables (`| * _ [ ] < > # \``)
  are backslash-escaped and newlines inside values are flattened.
- **Dashboard preview:** Markdown is rendered without `unsafe_allow_html`, and HTML
  reports are shown as source, not rendered.

`tests/integration/test_reporting.py` injects `<script>` and `|` through a username, a
title and an event description, and verifies that the output stays inert.

## Honest wording

Every report states that findings are risk indicators, not confirmed incidents, unless
the investigation records a resolution. Every report also states that the risk score is
a heuristic priority, not a probability.
