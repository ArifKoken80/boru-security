# syntax=docker/dockerfile:1
#
# BÖRÜ: Security Event Analytics & Detection Platform
# Builds a self-contained image that loads the synthetic sample week and serves the
# BÖRÜ Insight dashboard on port 8501.

FROM python:3.12-slim-bookworm

# Pinned uv binary (same version as local development).
COPY --from=ghcr.io/astral-sh/uv:0.11.8 /uv /usr/local/bin/uv

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

# 1) Dependencies only: this layer is cached until pyproject.toml or uv.lock changes.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --extra dashboard --no-install-project

# 2) Application code, configuration, Sigma rules, migrations and synthetic sample data.
COPY src ./src
COPY config ./config
COPY rules ./rules
COPY migrations ./migrations
COPY alembic.ini ./
COPY .streamlit ./.streamlit
COPY data/samples ./data/samples
RUN uv sync --frozen --no-dev --extra dashboard

# 3) Run as an unprivileged user. Only /app/var (database) and /app/reports are writable.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin boru \
    && mkdir -p /app/var /app/reports \
    && chown boru:boru /app/var /app/reports
USER boru

# The database lives on its own volume (/app/var) so it does not hide the bundled
# sample data in /app/data/samples.
ENV PATH="/app/.venv/bin:${PATH}" \
    BORU_DATABASE_URL="sqlite:////app/var/boru.db" \
    BORU_LOG_JSON=true \
    STREAMLIT_SERVER_HEADLESS=true \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false

VOLUME ["/app/var"]
EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=4)" || exit 1

# Loading is idempotent, so restarting the container never duplicates data.
CMD ["boru", "demo", "--address", "0.0.0.0"]
