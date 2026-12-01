"""SQLAlchemy ORM models (persistence layer).

These are deliberately separate from the Pydantic domain models in ``boru.models``:
the domain models carry validation and business meaning; these describe tables.
Conversion between the two lives in ``storage/convert.py``.

Schema overview::

    detection_rules 1──* alerts *──* events          (via alert_events)
                         alerts *──1 incidents 1──1 investigations
                                                     investigations 1──* investigation_notes
                                                     investigations 1──* investigation_history
                         reports *──1 incidents (optional)

PostgreSQL compatibility: only portable types are used (String, Text, Integer,
Float, Boolean, JSON, UTCDateTime), constraint names follow an explicit naming
convention (required for reliable Alembic migrations), and no raw SQL is used.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from boru.storage.types import UTCDateTime

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

INVESTIGATION_STATUSES = ("new", "investigating", "resolved", "false_positive")


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


alert_events = Table(
    "alert_events",
    Base.metadata,
    Column("alert_id", ForeignKey("alerts.alert_id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", ForeignKey("events.event_id", ondelete="RESTRICT"), primary_key=True),
    Column("position", Integer, nullable=False),
    Index("ix_alert_events_event_id", "event_id"),
)


class EventRow(Base):
    __tablename__ = "events"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    source: Mapped[str] = mapped_column(String(32), index=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    category: Mapped[str] = mapped_column(String(32))
    outcome: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16))
    source_ip: Mapped[str | None] = mapped_column(String(45))
    source_port: Mapped[int | None] = mapped_column(Integer)
    destination_ip: Mapped[str | None] = mapped_column(String(45))
    destination_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str | None] = mapped_column(String(16))
    username: Mapped[str | None] = mapped_column(String(255))
    target_username: Mapped[str | None] = mapped_column(String(255))
    hostname: Mapped[str | None] = mapped_column(String(255))
    resource: Mapped[str | None] = mapped_column(String(2048))
    description: Mapped[str] = mapped_column(Text)
    raw_event: Mapped[dict[str, Any]] = mapped_column(JSON)
    extra: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, default=dict)
    source_file: Mapped[str] = mapped_column(String(255))
    source_location: Mapped[int] = mapped_column(Integer)
    fingerprint: Mapped[str] = mapped_column(String(64))
    timezone_assumed: Mapped[bool] = mapped_column(default=False)
    ingested_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    __table_args__ = (
        # The two most common investigation queries: "everything from this IP / user, by time".
        Index("ix_events_source_ip_timestamp", "source_ip", "timestamp"),
        Index("ix_events_username_timestamp", "username", "timestamp"),
    )


class RuleRow(Base):
    __tablename__ = "detection_rules"

    rule_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))  # "detection" or "sequence"
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    default_severity: Mapped[str] = mapped_column(String(16))
    mitre_attack: Mapped[list[str]] = mapped_column(JSON, default=list)


class AlertRow(Base):
    __tablename__ = "alerts"

    alert_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    rule_id: Mapped[str] = mapped_column(
        ForeignKey("detection_rules.rule_id", ondelete="RESTRICT"), index=True
    )
    incident_id: Mapped[str | None] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="SET NULL"), index=True
    )
    rule_name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    detected_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    window_start: Mapped[datetime] = mapped_column(UTCDateTime)
    window_end: Mapped[datetime] = mapped_column(UTCDateTime)
    entity_type: Mapped[str] = mapped_column(String(16))
    entity_value: Mapped[str] = mapped_column(String(255), index=True)
    reason: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    recommended_actions: Mapped[list[str]] = mapped_column(JSON, default=list)
    mitre_attack: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    incident: Mapped[IncidentRow | None] = relationship(back_populates="alerts")


class IncidentRow(Base):
    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(String(512))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime)
    primary_entity_type: Mapped[str] = mapped_column(String(16))
    primary_entity_value: Mapped[str] = mapped_column(String(255), index=True)
    source_ips: Mapped[list[str]] = mapped_column(JSON, default=list)
    usernames: Mapped[list[str]] = mapped_column(JSON, default=list)
    rule_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    links: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    timeline: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    summary: Mapped[str] = mapped_column(Text)
    risk_score: Mapped[float] = mapped_column(Float, index=True)
    risk_priority: Mapped[str] = mapped_column(String(16), index=True)
    risk: Mapped[dict[str, Any]] = mapped_column(JSON)  # full RiskScore incl. factors
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    alerts: Mapped[list[AlertRow]] = relationship(
        back_populates="incident", order_by="AlertRow.detected_at"
    )
    investigation: Mapped[InvestigationRow | None] = relationship(
        back_populates="incident", cascade="all, delete-orphan", uselist=False
    )


class InvestigationRow(Base):
    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="CASCADE"), unique=True
    )
    status: Mapped[str] = mapped_column(String(20), index=True, default="new")
    assignee: Mapped[str | None] = mapped_column(String(255))
    resolution: Mapped[str | None] = mapped_column(Text)
    opened_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    __table_args__ = (
        CheckConstraint(
            "status IN (" + ", ".join(f"'{s}'" for s in INVESTIGATION_STATUSES) + ")",
            name="valid_status",
        ),
    )

    incident: Mapped[IncidentRow] = relationship(back_populates="investigation")
    notes: Mapped[list[NoteRow]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", order_by="NoteRow.id"
    )
    history: Mapped[list[HistoryRow]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", order_by="HistoryRow.id"
    )


class NoteRow(Base):
    __tablename__ = "investigation_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    author: Mapped[str] = mapped_column(String(255))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    investigation: Mapped[InvestigationRow] = relationship(back_populates="notes")


class HistoryRow(Base):
    """Append-only audit trail of investigation changes."""

    __tablename__ = "investigation_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    changed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    actor: Mapped[str] = mapped_column(String(255))
    action: Mapped[str] = mapped_column(String(32))
    old_value: Mapped[str | None] = mapped_column(String(255))
    new_value: Mapped[str | None] = mapped_column(String(255))
    comment: Mapped[str | None] = mapped_column(Text)

    investigation: Mapped[InvestigationRow] = relationship(back_populates="history")


class UserRow(Base):
    """Dashboard account. Only a scrypt hash of the password is stored."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="analyst")
    is_active: Mapped[bool] = mapped_column(default=True)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    __table_args__ = (CheckConstraint("role IN ('viewer', 'analyst')", name="valid_role"),)


class ReportRow(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str | None] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="SET NULL"), index=True
    )
    kind: Mapped[str] = mapped_column(String(16), index=True)  # "incident" or "summary"
    title: Mapped[str] = mapped_column(String(512))
    format: Mapped[str] = mapped_column(String(16))
    content: Mapped[str] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
