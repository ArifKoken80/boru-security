<p align="center">
  <img src="docs/images/banner.svg" alt="BÖRÜ: Security Event Analytics and Detection Platform. A faceted grey wolf head on a red shield." width="100%">
</p>

<p align="center">
  <a href="https://github.com/ArifKoken80/boru-security/actions/workflows/ci.yml"><img src="https://github.com/ArifKoken80/boru-security/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <img src="https://img.shields.io/badge/python-3.12%20%7C%203.13-3776AB?logo=python&amp;logoColor=white" alt="Python 3.12 | 3.13">
  <img src="https://img.shields.io/badge/detection-Sigma%20v2-E30A17" alt="Sigma v2 rules and correlations">
  <img src="https://img.shields.io/badge/ATT%26CK-mapped-E30A17" alt="MITRE ATT&amp;CK mapped">
  <img src="https://img.shields.io/badge/PostgreSQL%2016%20%7C%20SQLite-tested-336791?logo=postgresql&amp;logoColor=white" alt="PostgreSQL 16 and SQLite tested in CI">
  <img src="https://img.shields.io/badge/license-MIT-2cc5c5" alt="MIT license">
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#screenshots"><b>Screenshots</b></a> ·
  <a href="docs/sigma.md"><b>Sigma</b></a> ·
  <a href="docs/architecture.md"><b>Architecture</b></a>
</p>

BÖRÜ ingests security logs, normalizes them into one event model, detects suspicious
activity with explainable rules, correlates related alerts into incidents, ranks them with a
transparent risk score, and gives an analyst a dashboard to investigate and report on them.

*Börü* means **wolf** in Old Turkic. The emblem is the **grey wolf** of the Turkic legends,
drawn as a faceted head on a shield in the red and white of the Turkish flag.

> **Scope.** BÖRÜ is an educational, defensive security analytics project built to show how
> SIEM and SOC tooling works end to end. It is **not** a replacement for a production SIEM.
> All bundled data is synthetic. It contains no offensive capability.

![Overview dashboard](docs/images/overview.png)

## Contents

[What it does](#what-it-does) · [Quick start](#quick-start) · [Screenshots](#screenshots) ·
[Identity and language](#identity-and-language) · [Architecture](#architecture) · [Detection rules](#detection-rules) ·
[Sample data](#sample-data) · [Testing](#testing) · [Security scope](#security-scope) ·
[Documentation](#documentation) · [Roadmap](#roadmap)

## What it does

| Stage | What happens |
|---|---|
| **Ingest** | Reads JSONL, JSON, CSV and syslog text: application auth logs, firewall logs, web gateway logs, the Windows Security event log and Linux syslog (sshd, sudo). Every rejected record is reported with file, line and reason (bad JSON, missing field, invalid timestamp, duplicate). **Nothing is dropped silently.** |
| **Normalize** | Maps each source to a common `NormalizedEvent` with a dotted taxonomy (`auth.login.failure`, `network.connection.denied`, …). Every event keeps a link to its raw record and source line. All times are converted to UTC. |
| **Detect** | [Sigma](docs/sigma.md) rules plus 7 configurable built-in rules (brute force, password spraying, unusual login time, access-denial anomalies, off-hours admin activity, high event frequency, path enumeration). Each alert explains *why* it fired, lists its evidence events and suggests investigation steps. Rules are mapped to MITRE ATT&CK. |
| **Correlate** | Sequence rules catch multi-stage patterns such as *firewall denies → successful login from the same IP*. Union-find grouping turns related alerts into incidents and records why each pair was linked. |
| **Score** | An explainable 0–100 triage priority from 8 weighted factors. Every factor shows its observed value, weight and points, and the points add up to the score. |
| **Investigate** | A state machine (new → investigating → resolved / false positive). Closing an incident requires a justification. Notes, assignment and an append-only audit trail. |
| **Report** | Incident and summary reports in Markdown, self-contained HTML and JSON ([examples](docs/examples/)). |
| **Access control** | Dashboard sign-in with scrypt-hashed passwords, `viewer` / `analyst` roles, account lockout. Every investigation change is attributed to the signed-in account. |

## Quick start

**With uv** (Python 3.12+):

```bash
git clone https://github.com/ArifKoken80/boru-security.git
cd boru-security
uv sync --all-extras
uv run boru demo            # loads the synthetic sample week, opens http://localhost:8501
```

**With Docker:**

```bash
docker compose up --build   # http://localhost:8501
```

**Accounts** (optional: without any account the dashboard runs in local single-user mode):

```bash
uv run boru user add analyst.a                  # password is prompted, never an argument
uv run boru user add lead.b --role viewer
```

**From the command line:**

```bash
uv run boru analyze -v                          # events → alerts → incidents, with explanations
uv run boru incident list                       # work queue, highest risk first
uv run boru incident show inc_2ff6              # details, evidence, timeline, history
uv run boru incident status inc_2ff6 investigating --actor analyst.a
uv run boru report incident inc_2ff6 --format html
uv run boru ingest data/samples/auth_invalid.jsonl --source auth   # see validation at work
uv run boru sigma list                          # Sigma rules: loaded and skipped (with reason)
```

Run `uv run boru --help` for all commands. Your own **authorized** logs can be loaded with
`uv run boru load path/to/file.jsonl:auth` (sources: `auth`, `firewall`, `web`, `windows`, `syslog`).

## Screenshots

| | |
|---|---|
| ![Investigation view with risk breakdown](docs/images/investigations.png) | ![Incident timeline](docs/images/timeline.png) |
| **Investigation:** why alerts were grouped, and each factor's share of the risk score | **Timeline:** six failed RDP logons in the Windows log, then a successful one; both alerts fire at that moment |
| ![Analytics view](docs/images/analytics.png) | |
| **Analytics:** daily volume by source, authentication failures by hour, top sources | |

Screenshots show the Turkish interface (the default); switch to English in the sidebar.

## Identity and language

**Asena.** In the Old Turkic origin legend, a she-wolf named Asena raised the only survivor of
a destroyed tribe and became the ancestor of the Ashina, the ruling clan of the Göktürks. In the
Ergenekon legend, a grey wolf leads the Turks out of the mountains. A wolf that watches, guides
and protects fits a defensive security tool, which is why the project carries its name and image.
The emblem is generated from code by [`scripts/make_brand.py`](scripts/make_brand.py), so every
facet and colour is reviewable. The banner's motion is pure SVG/CSS and stops when the viewer
asks for reduced motion.

**Colours.** The interface uses the red (`#E30A17`) and white of the Turkish flag on a neutral
charcoal surface:

- Flag red marks the interface chrome only: the top rule, the active page, buttons and the
  emblem. It never encodes data.
- Data colours were chosen separately and checked for colour-vision deficiency and contrast:
  - severity uses a single-hue ordinal ramp,
  - log sources use blue, aqua, amber and white (white is always drawn dashed).
- The crescent and star are intentionally **not** part of the emblem: Turkish flag law
  (Law No. 2893) does not allow the flag or its likeness to be used in logos.

**Language.** The dashboard interface is Turkish by default, with English one click away in the
sidebar (or `BORU_UI_LANGUAGE=en`). Rule names, alert reasons and reports stay in English so
that they match MITRE ATT&CK terminology and can be shared as-is.

## Architecture

```mermaid
flowchart LR
    src["Logs<br/>auth · firewall · web<br/>windows · syslog"] --> ingest[Ingest]
    ingest --> norm[Normalize]
    ingest -. rejected records .-> issues[(Ingest issues)]
    norm --> detect["Detect<br/>built-in + Sigma"]
    norm --> seq["Sequences<br/>CORR + Sigma correlations"]
    detect --> corr[Correlate]
    seq --> corr
    corr --> score[Risk score]
    score --> db[("SQLite / PostgreSQL")]
    db --> ui["Investigate<br/>CLI · dashboard"]
    db --> rep["Report<br/>md · html · json"]
    classDef red fill:#e30a17,stroke:#9e0711,color:#fff
    class detect,seq,corr,score red
```

| Component | Role |
|---|---|
| **BÖRÜ Core** | Ingestion, validation, normalization, pipeline |
| **BÖRÜ Detect** | Rule engine and detection rules |
| **BÖRÜ Trace** | Sequence rules, incident correlation, risk scoring |
| **BÖRÜ Insight** | Streamlit + Plotly dashboard |
| **BÖRÜ Report** | Report generation and export |

Design principles: deterministic content-hash IDs (idempotent loading), UTC everywhere,
pure detection logic with no I/O, fail-fast configuration, and explanations attached to
every finding. See [docs/architecture.md](docs/architecture.md).

**Stack:** Python 3.12 · Pydantic 2 · SQLAlchemy 2 · Alembic · SQLite / PostgreSQL 16
(both tested in CI) · Streamlit · Plotly · pandas · pytest · Ruff · uv · Docker · GitHub Actions

## Detection rules

| Rule | Detects | ATT&CK |
|---|---|---|
| `BORU-AUTH-001` | ≥ 8 failed logins for one account within 10 min | T1110.001 |
| `BORU-AUTH-002` | Successful login far from the user's own usual hours | T1078 |
| `BORU-AUTH-003` | One IP failing on ≥ 5 different accounts within 30 min (spraying) | T1110.003 |
| `BORU-ACCESS-001` | ≥ 10 HTTP 401/403 for one user or IP within 15 min | T1083 |
| `BORU-ADMIN-001` | Off-hours admin actions or grants to privileged groups | T1098, T1136 |
| `BORU-FREQ-001` | ≥ 40 events from one IP within 5 min | T1595 |
| `BORU-RES-001` | Errors on ≥ 15 distinct web paths within 10 min (enumeration) | T1595.003 |
| `BORU-CORR-001` | Firewall denies, then a successful login from the same IP | T1046, T1078 |
| `BORU-CORR-002` | Several failed logins, then success for the same account | T1110, T1078 |
| `SIGMA-…` | Any [Sigma](https://sigmahq.io) detection or v2 correlation rule in `rules/sigma/` (seven ship with BÖRÜ) | from the rule's tags |

Thresholds live in [`config/rules.yaml`](config/rules.yaml). Rationale, known false
positives and tuning advice are in [docs/detection-rules.md](docs/detection-rules.md).

## Sample data

`data/samples/` holds a deterministic, **fully synthetic** week (2 335 events) from five
sources that deliberately use different field names and timestamp formats:

- `auth.jsonl`: ISO timestamps in UTC
- `firewall.csv`: timestamps without a time zone
- `web_access.json`: local time, +03:00
- `windows_security.jsonl`: Windows Security log (event IDs 4624, 4625, 4634, 4724, …) from a domain controller
- `linux_auth.log`: Linux bastion syslog (sshd, sudo) in rsyslog's high-precision text format

The week contains benign baseline activity (password typos, a nightly service-account
login, routine admin work, Internet background noise) and nine injected scenarios: brute
force, password spraying, denied probes followed by a login, off-hours privilege grants, web
path enumeration, an unusual login time, repeated access denials, and failed RDP logons
followed by a successful one (seen only in the Windows log), and a full SSH compromise chain
on a Linux host: brute force, a successful login, then `sudo` to join the sudo group and
create a new account.

The ground truth lives in a separate `scenarios.json` that the detection engine never sees.
Tests use it to check that:

- every scenario is detected,
- the benign baseline produces **no** alerts,
- the 20 resulting alerts (15 built-in, 5 Sigma) form 9 incidents, one per scenario,
- the SSH compromise chain (six rules in one incident, including an ordered Sigma correlation)
  ranks first with **critical** priority.

These results describe synthetic data designed for this project, not detection performance
on real traffic.

All IP addresses come from private (RFC 1918) or documentation (RFC 5737) ranges, so no real
host or organization is referenced; a test enforces this.

## Testing

```bash
uv run pytest --cov
```

The suite contains unit tests for parsing, validation, normalization, each rule (positive
and negative cases), correlation, scoring, storage, migrations, the investigation workflow,
reporting, the CLI, and headless tests of every dashboard view. It also contains
ground-truth scenario tests for detection quality.

CI runs everything on Linux (Python 3.12, 3.13) and Windows, builds and smoke-tests the
Docker image, and fails if branch coverage drops below 90%.

## Security scope

BÖRÜ is strictly defensive. It analyses logs you already have. It does not scan networks,
collect credentials or execute anything against other systems.

Security measures in the project itself:

- **Log content is treated as untrusted input.** The dashboard and HTML reports escape all
  log-derived text. HTML reports carry a strict Content-Security-Policy and make no external
  requests.
- **Queries are parameterized.** Free-text search is escaped, and page sizes are capped.
- **Configuration is validated at startup.** Database schemas are version-checked.
- **Dashboard accounts.**
  - Passwords are hashed with scrypt (memory-hard, per-user salt) and compared in constant time.
  - Passwords are never accepted as command-line arguments.
  - Five failed sign-ins lock an account for 15 minutes.
  - The error message is identical for unknown users, wrong passwords and locked accounts.
    A dummy hash is computed for unknown users, so response time does not reveal which
    accounts exist.
  - The `viewer` role is read-only.
  - The audit trail records the signed-in account, not a typed name.
- **The Docker image runs as a non-root user.** Docker Compose binds the dashboard to
  `127.0.0.1` only. A Streamlit sign-in is not a substitute for TLS or a reverse proxy
  on an untrusted network.
- **Secrets are not echoed.** The CLI masks database passwords in its output.
- **The repository contains no secrets, real logs or personal data.**

Alerts are risk indicators for investigation, not proof of compromise. The risk score is a
heuristic priority, not a probability.

## Documentation

| Document | Covers |
|---|---|
| [Architecture](docs/architecture.md) | Components, data flow, design principles, limitations |
| [Normalization](docs/normalization.md) | Event model and mapping decisions |
| [Detection rules](docs/detection-rules.md) | Every rule: logic, evidence, false positives, tuning |
| [Correlation](docs/correlation.md) | Sequence rules and incident grouping algorithm |
| [Risk scoring](docs/risk-scoring.md) | Factors, weights, results, limitations |
| [Data model](docs/data-model.md) | Schema, integrity, indexes, migrations, workflow |
| [Reporting](docs/reporting.md) | Report formats and output security |
| [Sigma rules](docs/sigma.md) | Supported Sigma subset, field and logsource mapping, using SigmaHQ rules |
| [Development guide](docs/development.md) | Setup, commands, conventions, schema changes |
| [Sample data](data/samples/README.md) | Datasets, address plan, scenarios |

## Roadmap

- [x] Windows Security event log source (added through one mapper; no rule changes)
- [x] Linux syslog source (sshd, sudo)
- [ ] Additional log sources (DNS, cloud audit logs) through new mappers
- [x] Sigma rules (selections, modifiers, conditions, `count() by` aggregation); unsupported rules skipped with a reason
- [x] Sigma v2 correlation rules (`event_count`, `value_count`, `temporal`, `temporal_ordered`)
- [ ] More Sigma modifiers (`base64offset`, `windash`) and correlation `aliases`
- [ ] Streaming ingestion with incremental incident updates
- [x] Shared-IP list (NAT, jump hosts) excluded from incident linking
- [x] Dashboard sign-in, roles and per-analyst identity in the audit trail
- [ ] Single sign-on (OIDC) and persistent sessions
- [x] PostgreSQL 16 in CI (full database test suite)
- [ ] `JSONB` columns and GIN indexes on PostgreSQL
- [ ] Learning factor weights from labelled incident history while keeping them explainable
- [ ] PDF report renderer

## License

[MIT](LICENSE)
