from datetime import UTC, datetime

import pytest

from boru.core.timeutils import parse_timestamp

T = datetime(2026, 11, 24, 9, 0, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("value", "assumed"),
    [
        ("2026-11-24T09:00:00Z", False),
        ("2026-11-24T12:00:00+03:00", False),  # offset converted to UTC
        ("2026-11-24 09:00:00", True),  # naive -> UTC assumed
        (1795510800, False),  # epoch seconds
        (1795510800000, False),  # epoch milliseconds
        ("1795510800", False),  # numeric string
    ],
)
def test_parse_valid(value, assumed):
    dt, was_assumed = parse_timestamp(value)
    assert dt == T
    assert dt.tzinfo is UTC
    assert was_assumed is assumed


@pytest.mark.parametrize(
    "value", ["yesterday", "", "   ", None, True, [], "1899-01-01T00:00:00Z", "2026-13-01"]
)
def test_parse_invalid(value):
    with pytest.raises(ValueError):
        parse_timestamp(value)
