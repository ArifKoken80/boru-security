"""Cached data access for the dashboard.

- The engine/session factory is a cached *resource* (one per database URL).
- Query results are cached *data* with a short TTL, keyed by the database URL so
  two databases never share cache entries.
- Write operations call ``invalidate()`` so the next render shows fresh data.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime

import pandas as pd
import streamlit as st
from sqlalchemy import inspect
from sqlalchemy.orm import Session, sessionmaker

from boru.core.config import get_settings
from boru.storage import stats
from boru.storage.db import create_db_engine, make_session_factory, session_scope
from boru.storage.queries import (
    EventFilter,
    IncidentDetail,
    count_events,
    get_incident_detail,
    list_incidents,
    query_events,
)

TTL = 60


def db_url() -> str:
    return get_settings().database_url


def _dispose(factory: sessionmaker[Session]) -> None:
    factory.kw["bind"].dispose()


# on_release closes the connection pool when the cached factory is evicted or cleared.
@st.cache_resource(show_spinner=False, on_release=_dispose)
def _factory(url: str) -> sessionmaker[Session]:
    return make_session_factory(create_db_engine(url))


@contextmanager
def session() -> Iterator[Session]:
    with session_scope(_factory(db_url())) as s:
        yield s


def invalidate() -> None:
    st.cache_data.clear()


@st.cache_data(ttl=TTL, show_spinner=False)
def schema_check(url: str) -> None:
    from boru.storage import migrate

    migrate.ensure_current(url)


@st.cache_data(ttl=TTL, show_spinner=False)
def database_ready(url: str) -> bool:
    engine = _factory(url).kw["bind"]
    return "events" in inspect(engine).get_table_names()


@st.cache_data(ttl=TTL, show_spinner=False)
def overview(url: str) -> dict:
    with session() as s:
        return stats.overview(s)


@st.cache_data(ttl=TTL, show_spinner=False)
def bounds(url: str) -> tuple[datetime | None, datetime | None]:
    with session() as s:
        return stats.time_bounds(s)


@st.cache_data(ttl=TTL, show_spinner=False)
def events_frame(url: str, f: EventFilter) -> pd.DataFrame:
    with session() as s:
        df = pd.DataFrame(stats.event_frame(s, f))
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df


@st.cache_data(ttl=TTL, show_spinner=False)
def events_page(url: str, f: EventFilter, limit: int, offset: int) -> tuple[pd.DataFrame, int]:
    with session() as s:
        total = count_events(s, f)
        rows = query_events(s, f, limit=limit, offset=offset)
    df = pd.DataFrame(
        [
            {
                "timestamp": e.timestamp,
                "source": e.source,
                "event_type": e.event_type.value,
                "severity": e.severity.value,
                "source_ip": e.source_ip,
                "username": e.username,
                "resource": e.resource,
                "description": e.description,
                "event_id": e.event_id,
                "raw_event": e.raw_event,
                "metadata": e.metadata,
                "provenance": e.provenance.model_dump(),
            }
            for e in rows
        ]
    )
    return df, total


@st.cache_data(ttl=TTL, show_spinner=False)
def top_sources(url: str, f: EventFilter, limit: int = 10) -> pd.DataFrame:
    with session() as s:
        return pd.DataFrame(stats.top_sources(s, f, limit))


@st.cache_data(ttl=TTL, show_spinner=False)
def alerts(url: str) -> pd.DataFrame:
    with session() as s:
        df = pd.DataFrame(stats.alert_frame(s))
    if not df.empty:
        df["detected_at"] = pd.to_datetime(df["detected_at"], utc=True)
    return df


@st.cache_data(ttl=TTL, show_spinner=False)
def rules(url: str) -> pd.DataFrame:
    with session() as s:
        return pd.DataFrame(stats.rule_catalog(s))


@st.cache_data(ttl=TTL, show_spinner=False)
def incidents(url: str) -> pd.DataFrame:
    with session() as s:
        rows = list_incidents(s)
    return pd.DataFrame([r.__dict__ for r in rows])


@st.cache_data(ttl=TTL, show_spinner=False)
def incident_detail(url: str, incident_id: str) -> IncidentDetail:
    with session() as s:
        return get_incident_detail(s, incident_id)
