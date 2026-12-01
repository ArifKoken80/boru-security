"""Log source specifications.

A ``SourceSpec`` tells the ingestion layer *how* to read a source (file format)
and *what* the minimum valid record looks like (required fields, timestamp field).
Normalization mappers (Phase 3) are keyed by the same source name.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from boru.core.exceptions import ConfigurationError


class LogFormat(StrEnum):
    JSONL = "jsonl"
    JSON = "json"
    CSV = "csv"
    SYSLOG = "syslog"


FORMAT_EXTENSIONS: dict[LogFormat, frozenset[str]] = {
    LogFormat.JSONL: frozenset({".jsonl", ".ndjson"}),
    LogFormat.JSON: frozenset({".json"}),
    LogFormat.CSV: frozenset({".csv"}),
    LogFormat.SYSLOG: frozenset({".log"}),
}


@dataclass(frozen=True, slots=True)
class SourceSpec:
    name: str
    format: LogFormat
    timestamp_field: str
    required_fields: tuple[str, ...]
    description: str = ""

    def __post_init__(self) -> None:
        if self.timestamp_field not in self.required_fields:
            raise ConfigurationError(
                f"source '{self.name}': timestamp field '{self.timestamp_field}' "
                "must be listed in required_fields"
            )


KNOWN_SOURCES: dict[str, SourceSpec] = {
    spec.name: spec
    for spec in (
        SourceSpec(
            name="auth",
            format=LogFormat.JSONL,
            timestamp_field="ts",
            required_fields=("ts", "action", "src_ip"),
            description="Authentication service events (login, lockout, admin actions).",
        ),
        SourceSpec(
            name="firewall",
            format=LogFormat.CSV,
            timestamp_field="timestamp",
            required_fields=("timestamp", "action", "src_ip", "dst_ip", "dst_port"),
            description="Perimeter/internal firewall allow and deny decisions.",
        ),
        SourceSpec(
            name="windows",
            format=LogFormat.JSONL,
            timestamp_field="TimeCreated",
            required_fields=("TimeCreated", "EventID", "Computer"),
            description="Windows Security event log (one JSON object per event).",
        ),
        SourceSpec(
            name="syslog",
            format=LogFormat.SYSLOG,
            timestamp_field="timestamp",
            required_fields=("timestamp", "host", "program", "message"),
            description="Linux syslog lines (rsyslog high-precision format), e.g. sshd and sudo.",
        ),
        SourceSpec(
            name="web",
            format=LogFormat.JSON,
            timestamp_field="time",
            required_fields=("time", "client_ip", "method", "path", "status"),
            description="Web gateway access log for the internal portal.",
        ),
    )
}


def get_source(name: str) -> SourceSpec:
    try:
        return KNOWN_SOURCES[name]
    except KeyError:
        known = ", ".join(sorted(KNOWN_SOURCES))
        raise ConfigurationError(f"unknown source '{name}' (known: {known})") from None
