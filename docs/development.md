# Development Guide

## Prerequisites

- Python 3.12+
- [uv](https://docs.astral.sh/uv/) (dependency and environment manager)
- Git
- Docker (optional; CI builds and tests the image)

## Setup

```bash
git clone https://github.com/ArifKoken80/boru-security.git
cd boru-security
uv sync --all-extras          # creates .venv from uv.lock, including dashboard and dev tools
uv run boru info              # prints the resolved configuration
```

`uv run <cmd>` always runs inside the project's virtual environment.

## Everyday commands

| Task | Command |
|---|---|
| Run all tests | `uv run pytest` |
| Tests with coverage | `uv run pytest --cov` |
| One test file | `uv run pytest tests/unit/test_detection_rules.py -q` |
| Lint | `uv run ruff check .` |
| Format | `uv run ruff format .` |
| Load sample data and open the dashboard | `uv run boru demo` |
| Dashboard only | `uv run boru dashboard` |
| Analyze without storing | `uv run boru analyze -v` |
| Regenerate synthetic samples | `uv run boru generate-samples` |
| Create a dashboard account | `uv run boru user add <name> [--role viewer]` |
| List / disable / reset accounts | `uv run boru user list`, `user disable <name>`, `user passwd <name>` |

CI runs `ruff check`, `ruff format --check` and `pytest --cov` on Linux (Python 3.12 and
3.13) and Windows (Python 3.12), runs the database tests again on PostgreSQL 16, runs an end-to-end CLI smoke test, and builds and
smoke-tests the Docker image. Branch coverage below 90% fails the build.

## Configuration

Settings come from environment variables prefixed with `BORU_`, then `.env`, then
defaults (`src/boru/core/config.py`). Copy `.env.example` to start.

| Variable | Default | Meaning |
|---|---|---|
| `BORU_DATABASE_URL` | `sqlite:///<repo>/data/boru.db` | SQLAlchemy URL |
| `BORU_LOG_LEVEL` | `INFO` | `DEBUG` … `CRITICAL` |
| `BORU_LOG_JSON` | `false` | JSON log lines (used in Docker) |
| `BORU_UI_LANGUAGE` | `tr` | Default dashboard language (`tr` or `en`); viewers can switch in the sidebar |
| `BORU_DASHBOARD_AUTH` | `auto` | `auto`: sign-in required as soon as one account exists; `required`: always |
| `BORU_MAX_FILE_SIZE_MB` | `100` | Per-file ingestion limit |

Detection thresholds, correlation windows and risk weights live in `config/rules.yaml`.
Invalid values are rejected at startup.

## Project layout

```
src/boru/
  core/           config, logging, errors, time parsing, pipeline, analysis entry point
  ingestion/      source specs, JSONL/JSON/CSV readers, validation
  normalization/  per-source mappers to NormalizedEvent
  models/         Pydantic domain models (event, alert, incident, risk, investigation)
  detection/      rule base class, window helpers, 7 rules, engine
  correlation/    sequence rules, incident grouping
  scoring/        explainable risk scoring
  storage/        SQLAlchemy models, migrations helper, repository, queries, stats
  investigation/  investigation workflow service
  reporting/      report builder and renderers
  dashboard/      Streamlit app, views, charts, theme
  demo/           deterministic synthetic data generator
  cli.py          `boru` command
config/rules.yaml          rule, correlation and scoring configuration
data/samples/              synthetic logs + scenarios.json (ground truth)
migrations/                Alembic migrations
tests/unit, tests/integration
docs/
```

## Conventions

- **Synthetic or authorized data only.** Never commit real logs, credentials or personal
  data. Sample IP addresses use RFC 1918 and RFC 5737 ranges, and a test enforces this.
- **UTC everywhere.** Use timezone-aware datetimes. Ruff's `DTZ` rules flag naive ones.
- **Never drop input silently.** Report every rejected item with its location and reason.
- **Explain every finding.** A rule must fill `reason`, `evidence`, `event_ids` and
  `recommended_actions`.
- **Translate interface text.** Every dashboard label goes through `dashboard/i18n.t()`;
  a test fails if any key is missing a Turkish or English entry.
- **Escape untrusted text.** Anything from logs that reaches HTML must go through
  `html.escape` (`dashboard/theme.esc`, `reporting/render.h`).
- **Tests come with the change.** A new rule needs positive and negative tests, and the
  scenario tests (`test_detection_scenarios.py`) must stay green: every scenario
  detected, no alerts on the benign baseline.

## Changing the database schema

```bash
# 1. edit src/boru/storage/models.py
# 2. generate a migration
uv run alembic revision --autogenerate -m "describe the change"
# 3. REVIEW the generated file in migrations/versions/
#    e.g. a NOT NULL column needs a default or a backfill for existing rows (see 0002)
# 4. apply it locally
uv run boru db upgrade
```

`test_migrations_match_models` fails if a model changes without a migration.
`test_migration_0002.py` shows how to test a migration against existing data.

## Synthetic data

`src/boru/demo/synthetic.py` generates a deterministic week of baseline activity plus
eight injected scenarios. If you change the generator, run
`uv run boru generate-samples` and commit the new files:
`test_committed_samples_are_up_to_date` checks that the committed samples match the
generator output.

## Docker

```bash
docker compose up --build     # http://localhost:8501
```

The image runs as a non-root user (uid 10001). The database is stored on the `/app/var`
volume, and loading is idempotent, so restarts never duplicate data.

## Commit messages

[Conventional Commits](https://www.conventionalcommits.org/) style: `feat(scope): …`,
`fix: …`, `ci: …`, `docs: …`, `chore: …`.
