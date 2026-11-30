"""Test helpers for building NormalizedEvents without going through files."""

from __future__ import annotations

import itertools
from datetime import UTC, datetime, timedelta

from boru.models.event import (
    DEFAULT_EVENT_SEVERITY,
    EventOutcome,
    EventType,
    NormalizedEvent,
    Provenance,
)

BASE = datetime(2026, 11, 24, 10, 0, tzinfo=UTC)  # a Tuesday, 10:00 UTC
_counter = itertools.count(1)

_OUTCOME = {
    EventType.AUTH_LOGIN_SUCCESS: EventOutcome.SUCCESS,
    EventType.AUTH_LOGIN_FAILURE: EventOutcome.FAILURE,
    EventType.WEB_REQUEST_SUCCESS: EventOutcome.SUCCESS,
    EventType.WEB_REQUEST_FORBIDDEN: EventOutcome.FAILURE,
    EventType.WEB_REQUEST_NOT_FOUND: EventOutcome.FAILURE,
    EventType.NETWORK_CONNECTION_DENIED: EventOutcome.FAILURE,
    EventType.NETWORK_CONNECTION_ALLOWED: EventOutcome.SUCCESS,
}


def make_event(
    event_type: EventType,
    *,
    at: datetime | None = None,
    minutes: float = 0,
    seconds: float = 0,
    source_ip: str | None = "10.20.1.10",
    username: str | None = None,
    target_username: str | None = None,
    resource: str | None = None,
    metadata: dict | None = None,
    source: str = "test",
) -> NormalizedEvent:
    n = next(_counter)
    ts = (at or BASE) + timedelta(minutes=minutes, seconds=seconds)
    return NormalizedEvent(
        event_id=f"evt_test_{n:06d}",
        timestamp=ts,
        source=source,
        event_type=event_type,
        outcome=_OUTCOME.get(event_type, EventOutcome.SUCCESS),
        severity=DEFAULT_EVENT_SEVERITY[event_type],
        source_ip=source_ip,
        username=username,
        target_username=target_username,
        resource=resource,
        description=f"test event {n}",
        raw_event={},
        metadata=metadata or {},
        provenance=Provenance(source_file="test", location=n, fingerprint=f"fp{n}"),
    )


def series(
    event_type: EventType, count: int, every_seconds: float, **kwargs
) -> list[NormalizedEvent]:
    start = kwargs.pop("seconds", 0)
    return [
        make_event(event_type, seconds=start + i * every_seconds, **kwargs) for i in range(count)
    ]
