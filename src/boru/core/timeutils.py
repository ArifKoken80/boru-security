"""Timestamp parsing.

Every timestamp inside BÖRÜ is a timezone-aware ``datetime`` in UTC. Correlation
across sources is meaningless if one source logs in UTC and another in local time,
so all conversion happens once, here, at the edge of the system.

Accepted inputs:
- ISO 8601 with ``Z`` or an offset  -> converted to UTC
- ISO 8601 without offset           -> *assumed* UTC (flagged to the caller)
- Unix epoch seconds or milliseconds (number or numeric string)
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

MIN_TIMESTAMP = datetime(2000, 1, 1, tzinfo=UTC)
MAX_TIMESTAMP = datetime(2100, 1, 1, tzinfo=UTC)

_NUMERIC = re.compile(r"^\d+(\.\d+)?$")
_EPOCH_MS_THRESHOLD = 1e11  # larger values are treated as milliseconds


def parse_timestamp(value: object) -> tuple[datetime, bool]:
    """Parse ``value`` into a UTC datetime.

    Returns ``(timestamp, timezone_assumed)``. ``timezone_assumed`` is True when the
    input carried no timezone information and UTC was assumed.

    Raises ``ValueError`` with a human-readable reason on failure.
    """
    if isinstance(value, bool):  # bool is a subclass of int; reject explicitly
        raise ValueError("boolean is not a valid timestamp")

    assumed = False
    if isinstance(value, int | float):
        dt = _from_epoch(float(value))
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("timestamp is empty")
        if _NUMERIC.match(text):
            dt = _from_epoch(float(text))
        else:
            try:
                dt = datetime.fromisoformat(text)
            except ValueError:
                raise ValueError(f"unrecognised timestamp format: {value!r}") from None
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
                assumed = True
            dt = dt.astimezone(UTC)
    else:
        raise ValueError(f"unsupported timestamp type: {type(value).__name__}")

    if not MIN_TIMESTAMP <= dt < MAX_TIMESTAMP:
        raise ValueError(f"timestamp out of accepted range: {dt.isoformat()}")
    return dt, assumed


def _from_epoch(number: float) -> datetime:
    if number > _EPOCH_MS_THRESHOLD:
        number /= 1000
    try:
        return datetime.fromtimestamp(number, tz=UTC)
    except (OverflowError, OSError, ValueError):
        raise ValueError(f"invalid epoch timestamp: {number}") from None
