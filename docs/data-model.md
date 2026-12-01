# Data Model and Storage

BÖRÜ persists analysis results with **SQLAlchemy 2.x** and manages the schema with
**Alembic** migrations. SQLite is the default (`data/boru.db`). The design avoids
anything SQLite-specific so PostgreSQL can be used by changing `BORU_DATABASE_URL`.

## Two kinds of models

| Layer | Location | Purpose |
|---|---|---|
| Domain models (Pydantic) | `src/boru/models/` | Validation, business meaning; used by ingestion, detection, correlation, scoring |
| ORM models (SQLAlchemy) | `src/boru/storage/models.py` | Tables, keys, indexes |

Conversion is explicit (`storage/convert.py`). Detection and correlation never import
the database. They are pure functions over domain models, so they can be tested
without one.

## Entity relationships

```
detection_rules 1───* alerts *───* events            (alert_events: alert_id, event_id, position)
                       alerts *───1 incidents
                                   incidents 1───1 investigations
                                                   investigations 1───* investigation_notes
                                                   investigations 1───* investigation_history
                                   incidents 1───* reports (optional link)
```

## Tables

| Table | Key | Notes |
|---|---|---|
| `events` | `event_id` (content hash) | Normalized events + `raw_event` + provenance (file, line, fingerprint) |
| `detection_rules` | `rule_id` | Rule catalogue (detection and sequence rules), synced on every load |
| `alerts` | `alert_id` (hash) | Evidence, reason, recommended actions, ATT&CK; FK to rule and incident |
| `alert_events` | (`alert_id`, `event_id`) | Many-to-many with `position` so evidence order is preserved |
| `incidents` | `incident_id` (hash) | Correlation result + full risk score (`risk` JSON) + `risk_score`/`risk_priority` columns for sorting |
| `investigations` | `id`; unique `incident_id` | Status, assignee, resolution, opened/updated/closed timestamps |
| `investigation_notes` | `id` | Analyst notes |
| `investigation_history` | `id` | Append-only audit trail of every change |
| `reports` | `id` | Generated reports (kind, format, author, content) |
| `users` | `id`; unique `username` | Dashboard accounts: scrypt hash, role (`viewer` / `analyst`, CHECK constraint), active flag, failed attempts, lockout time, last sign-in |

## Integrity

- **Foreign keys** with explicit `ON DELETE` behaviour:
  - Deleting an alert removes its evidence links (`CASCADE`).
  - An event referenced as evidence cannot be deleted (`RESTRICT`).
  - Deleting an incident removes its investigation (`CASCADE`) and detaches its alerts (`SET NULL`).
- SQLite does not enforce foreign keys by default. `create_db_engine` turns them on
  (`PRAGMA foreign_keys=ON`) for every connection, and a test proves an invalid
  reference is rejected.
- A **CHECK constraint** limits `investigations.status` to the four valid values.
- A **unique constraint** guarantees one investigation per incident.
- All constraints follow a naming convention (`fk_<table>_<column>_<referred>` etc.).
  This makes Alembic migrations reliable, especially on PostgreSQL.

## Timestamps

All timestamp columns use `UTCDateTime` (`storage/types.py`). SQLite has no
timezone-aware datetime type, and a plain `DateTime(timezone=True)` silently returns
*naive* values there. `UTCDateTime` stores UTC, re-attaches UTC on read, and **rejects
naive datetimes on write**. Every timestamp read back is therefore timezone-aware UTC,
on any backend.

## Indexes

Chosen for the queries the CLI and dashboard actually run:

| Index | Query it serves |
|---|---|
| `events(timestamp)` | Time-range filtering and the default newest-first ordering |
| `events(source_ip, timestamp)` | "Everything this IP did, in order" |
| `events(username, timestamp)` | "Everything this account did, in order" |
| `events(event_type)`, `events(source)` | Type and source filters |
| `alerts(detected_at)`, `alerts(severity)`, `alerts(rule_id)`, `alerts(entity_value)` | Alert lists and filters |
| `alert_events(event_id)` | "Which alerts reference this event?" |
| `incidents(risk_score)`, `incidents(risk_priority)` | The work queue, ordered by risk |
| `investigations(status)` | Status filters |

## Idempotent loading

Every ID is a content hash, so `save_analysis` can run any number of times:
- Existing events and alerts are skipped.
- Incidents are refreshed (scores, summary).
- **Investigation state is never overwritten:** a re-analysis does not reset an incident
  an analyst has already closed.

Loading the sample data twice inserts 2 258 events the first time and 0 the second
(tested).

## Query safety

All queries are built with the SQLAlchemy expression API using bound parameters. Free-text
search uses `contains(..., autoescape=True)`, so user input such as `%` is matched
literally and can never change the SQL. Page size is capped (1 000 rows).

## Migrations

```bash
uv run boru db upgrade     # apply migrations (also run automatically by `boru load`)
uv run boru db current     # show current vs head revision

# after changing storage/models.py:
uv run alembic revision --autogenerate -m "describe change"
# review the generated file in migrations/versions/ before committing
```

`tests/integration/test_storage.py::test_migrations_match_models` compares the
migrated schema with the ORM models and fails if a model change has no migration.

## Investigation workflow

```
new ──► investigating ──► resolved
 │            │
 └──────┬─────┴─────────► false_positive
        │
resolved / false_positive ──(reopen)──► investigating
```

- Only these transitions are allowed (`models/investigation.py`).
- Closing (`resolved`, `false_positive`) requires a justification, stored as `resolution`.
- Reopening clears `closed_at` and `resolution`.
- Every status change, assignment and note appends an `investigation_history` row
  (actor, time, old and new value, comment). Rows are never edited.

## PostgreSQL

```bash
uv sync --extra postgres          # installs psycopg
export BORU_DATABASE_URL=postgresql+psycopg://user:password@localhost/boru
uv run boru db upgrade
```

**Tested in CI on PostgreSQL 16.** A dedicated job runs the whole database-backed test
suite against a PostgreSQL service container: storage, both migrations (upgrade,
downgrade, backfill), the investigation workflow, reporting, the CLI and the dashboard.
Each test gets its own freshly created database. The job also runs an end-to-end load
twice, which checks idempotency. To run the same suite locally:

```bash
export BORU_TEST_POSTGRES_URL=postgresql+psycopg://user:password@localhost/postgres
uv run pytest
```

The CLI prints the database URL with the password masked (`database_url_safe`).
JSON columns use the portable `JSON` type. On PostgreSQL they could be upgraded to
`JSONB` for indexing.
