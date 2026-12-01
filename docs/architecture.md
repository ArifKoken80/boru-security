# Architecture

BÖRÜ is a batch analytics pipeline with a persistence layer and two front ends (CLI and
dashboard). Every stage is a plain function over typed models, so each one can be tested
on its own and the whole flow can be tested end to end.

## Components

| Component | Packages | Responsibility |
|---|---|---|
| **BÖRÜ Core** | `core`, `ingestion`, `normalization`, `models` | Configuration, logging, errors; reading JSONL/JSON/CSV with structured error reporting; mapping every source to one event model; pipeline coordination |
| **BÖRÜ Detect** | `detection`, `sigma` | Seven configurable, explainable built-in rules plus Sigma rules; rule engine with fail-fast config and per-rule isolation |
| **BÖRÜ Trace** | `correlation`, `scoring` | Multi-stage sequence rules; alert-to-incident grouping; explainable risk scoring |
| **Persistence & workflow** | `storage`, `investigation` | SQLAlchemy models, Alembic migrations, idempotent loading, queries; investigation state machine with audit trail |
| **BÖRÜ Insight** | `dashboard`, `auth` | Streamlit dashboard (Turkish / English interface) with sign-in and roles: overview, events, detections, investigations, analytics, reports |
| **BÖRÜ Report** | `reporting` | Incident and summary reports in Markdown, HTML and JSON |

## Data flow

```
 log files (JSONL / JSON / CSV)
        │  ingestion: file checks, decoding, required fields, timestamps, duplicates
        ▼
 RawRecord ─────────────── rejected → IngestionIssue (file, line, reason)
        │  normalization: per-source mapper
        ▼
 NormalizedEvent ───────── invalid values → issue (invalid_field_value)
        │
        ├──► detection rules ───────► Alert ─┐
        │                                    ├──► grouping (union-find) ──► Incident ──► RiskScore
        └──► sequence rules (CORR) ─► Alert ─┘
                                                          │
                              storage (SQLite / PostgreSQL-compatible, Alembic)
                                                          │
                         ┌────────────────────────────────┼─────────────────────┐
                         ▼                                ▼                     ▼
                  investigation workflow           dashboard (Insight)    reports (md/html/json)
```

The single end-to-end entry point is `boru.core.analysis.analyze_files()`. The CLI
(`boru analyze`, `boru load`) and the tests use it.

## Design principles

**Nothing is dropped silently.** Each non-blank input item becomes exactly one record or
one issue that names its file, line and reason. A file that cannot be read is reported,
and processing continues with the other files.

**One time zone.** Every timestamp becomes timezone-aware UTC at the edge
(`core/timeutils.py`), and the database layer enforces it (`storage/types.py`). Naive
timestamps are flagged on input and rejected on storage.

**Deterministic and idempotent.** Event, alert and incident IDs are content hashes.
The same logs always produce the same results with the same IDs, so loading data twice
changes nothing. A re-analysis never overwrites an analyst's investigation state.

**Explainable by construction.** Every alert carries a `reason` with concrete numbers,
the IDs of its evidence events, a structured `evidence` dict and recommended
investigation steps. Every incident lists the correlation links that grouped it. Every
risk score lists its factors, and the factor points add up to the score.

**Honest language.** Alerts and incidents are described as risk indicators. The risk
score is labelled a heuristic triage priority, not a probability.

**Pure core, thin edges.** Detection, correlation and scoring never import the database
or Streamlit. Storage converts between Pydantic domain models and SQLAlchemy rows in one
place (`storage/convert.py`).

**Fail fast on configuration.** Unknown rule IDs, misspelled parameters, out-of-range
thresholds, scoring weights that do not sum to 100, and stale database schemas are
rejected at startup with a clear message.

## Extending BÖRÜ

| To add… | Touch |
|---|---|
| A log source | `ingestion/sources.py` (a `SourceSpec`) and `normalization/mappers.py` (one mapper) |
| A detection rule | Write a Sigma rule in `rules/sigma/` ([docs](sigma.md)), or for logic Sigma can't express, subclass `DetectionRule` in `detection/rules.py` |
| A sequence rule | `correlation/sequences.py` (add to `SEQUENCE_RULES`) |
| A risk factor | `scoring/engine.py` (`_FACTORS`, `DEFAULT_WEIGHTS`) and `config/rules.yaml` |
| A report format | `reporting/render.py` (add to `RENDERERS`) |
| A table or column | `storage/models.py`, then `alembic revision --autogenerate` and review the result |

## Related documents

- [Normalization](normalization.md)
- [Detection rules](detection-rules.md)
- [Correlation](correlation.md)
- [Risk scoring](risk-scoring.md)
- [Data model and storage](data-model.md)
- [Reporting](reporting.md)
- [Development guide](development.md)

## Known limitations

- **Batch, not streaming.** Analysis runs over a complete set of logs. AUTH-002's user
  baseline therefore includes events after the one being evaluated.
- **Rule thresholds were tuned on synthetic data.** A real environment needs its own baseline.
- **Shared IPs must be declared.** NAT gateways and jump hosts carry many users' activity
  under one IP. Networks listed in `correlation.shared_ips` are excluded from linking;
  undeclared ones can still over-link (see [correlation](correlation.md)).
- **Sign-in is session-based.** Accounts, roles and lockout are built in, but there is no
  SSO and a browser refresh signs the user out. Use TLS or a reverse proxy before exposing
  the dashboard beyond `127.0.0.1`.
- **SQLite by default.** PostgreSQL 16 is tested in CI; other databases are not.
