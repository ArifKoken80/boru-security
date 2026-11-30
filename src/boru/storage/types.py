"""Custom column types.

``UTCDateTime`` guarantees that every timestamp leaving the database is a
timezone-aware UTC datetime, on every backend:

- SQLite has no timezone-aware datetime type. ``DateTime(timezone=True)`` silently
  returns *naive* values there, which would break every time comparison in BÖRÜ.
  We store naive UTC and re-attach UTC on read.
- PostgreSQL stores ``timestamptz`` natively; values are normalised to UTC.

Naive datetimes are rejected on write: an ambiguous timestamp is a bug, not data.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime
from sqlalchemy.engine import Dialect
from sqlalchemy.types import TypeDecorator


class UTCDateTime(TypeDecorator[datetime]):
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> Any:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime cannot be stored; attach a timezone first")
        value = value.astimezone(UTC)
        return value.replace(tzinfo=None) if dialect.name == "sqlite" else value

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
