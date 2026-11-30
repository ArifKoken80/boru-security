"""The normalized event model: BÖRÜ's common internal representation.

Every source-specific record is mapped to a ``NormalizedEvent``. Detection,
correlation and scoring only ever see this model, never raw source fields.
See ``docs/normalization.md`` for the design rationale.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, computed_field, field_validator


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Numeric order for comparisons: info=0 … critical=4."""
        return list(Severity).index(self)


class EventCategory(StrEnum):
    AUTHENTICATION = "authentication"
    ADMINISTRATION = "administration"
    NETWORK = "network"
    WEB = "web"
    UNKNOWN = "unknown"


class EventOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class EventType(StrEnum):
    """Dotted taxonomy: ``<category>.<object>.<action>``."""

    AUTH_LOGIN_SUCCESS = "auth.login.success"
    AUTH_LOGIN_FAILURE = "auth.login.failure"
    AUTH_LOGOUT = "auth.logout"
    AUTH_ACCOUNT_LOCKOUT = "auth.account.lockout"
    ADMIN_USER_CREATED = "admin.user.created"
    ADMIN_USER_MODIFIED = "admin.user.modified"
    ADMIN_PRIVILEGE_CHANGE = "admin.privilege.change"
    ADMIN_PASSWORD_RESET = "admin.password.reset"
    NETWORK_CONNECTION_ALLOWED = "network.connection.allowed"
    NETWORK_CONNECTION_DENIED = "network.connection.denied"
    WEB_REQUEST_SUCCESS = "web.request.success"
    WEB_REQUEST_FORBIDDEN = "web.request.forbidden"
    WEB_REQUEST_NOT_FOUND = "web.request.not_found"
    WEB_REQUEST_ERROR = "web.request.error"
    UNKNOWN = "unknown"

    @property
    def category(self) -> EventCategory:
        return _CATEGORY_BY_PREFIX.get(self.value.split(".", 1)[0], EventCategory.UNKNOWN)


_CATEGORY_BY_PREFIX = {
    "auth": EventCategory.AUTHENTICATION,
    "admin": EventCategory.ADMINISTRATION,
    "network": EventCategory.NETWORK,
    "web": EventCategory.WEB,
}

# Event-level severity describes a single event in isolation. It is intentionally
# conservative: one failed login is "low". Alert severity (Phase 4) is separate and
# depends on patterns across many events.
DEFAULT_EVENT_SEVERITY: dict[EventType, Severity] = {
    EventType.AUTH_LOGIN_SUCCESS: Severity.INFO,
    EventType.AUTH_LOGIN_FAILURE: Severity.LOW,
    EventType.AUTH_LOGOUT: Severity.INFO,
    EventType.AUTH_ACCOUNT_LOCKOUT: Severity.MEDIUM,
    EventType.ADMIN_USER_CREATED: Severity.LOW,
    EventType.ADMIN_USER_MODIFIED: Severity.INFO,
    EventType.ADMIN_PRIVILEGE_CHANGE: Severity.MEDIUM,
    EventType.ADMIN_PASSWORD_RESET: Severity.LOW,
    EventType.NETWORK_CONNECTION_ALLOWED: Severity.INFO,
    EventType.NETWORK_CONNECTION_DENIED: Severity.LOW,
    EventType.WEB_REQUEST_SUCCESS: Severity.INFO,
    EventType.WEB_REQUEST_FORBIDDEN: Severity.LOW,
    EventType.WEB_REQUEST_NOT_FOUND: Severity.INFO,
    EventType.WEB_REQUEST_ERROR: Severity.LOW,
    EventType.UNKNOWN: Severity.INFO,
}


class Provenance(BaseModel):
    """Where an event came from, so any finding can be traced back to the raw log."""

    model_config = ConfigDict(frozen=True)

    source_file: str
    location: int
    fingerprint: str
    timezone_assumed: bool = False


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(description="Deterministic ID derived from source + content hash.")
    timestamp: AwareDatetime
    source: str
    event_type: EventType
    outcome: EventOutcome = EventOutcome.UNKNOWN
    severity: Severity = Severity.INFO

    source_ip: str | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_ip: str | None = None
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = None

    username: str | None = Field(default=None, description="Actor account.")
    target_username: str | None = Field(default=None, description="Account acted upon.")
    hostname: str | None = None
    resource: str | None = Field(
        default=None, description="What was accessed: URL path, host:port/proto, or host."
    )

    description: str
    raw_event: dict[str, Any]
    metadata: dict[str, Any] = Field(default_factory=dict)
    provenance: Provenance

    @computed_field  # type: ignore[prop-decorator]
    @property
    def category(self) -> EventCategory:
        return self.event_type.category

    @field_validator("timestamp")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def _valid_ip(cls, value: str | None) -> str | None:
        return None if value is None else str(ipaddress.ip_address(value.strip()))
