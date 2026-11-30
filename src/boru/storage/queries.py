"""Read-side queries used by the CLI and the dashboard.

All filtering, ordering and pagination happen in SQL (using the indexes defined on
the models), never by loading whole tables into Python.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from boru.core.exceptions import NotFoundError
from boru.models.alert import Alert
from boru.models.event import NormalizedEvent
from boru.models.incident import Incident
from boru.models.risk import RiskScore
from boru.storage.convert import alert_from_row, event_from_row, incident_from_row, risk_from_row
from boru.storage.models import AlertRow, EventRow, IncidentRow, InvestigationRow, alert_events

MAX_PAGE_SIZE = 1000


@dataclass(frozen=True)
class EventFilter:
    start: datetime | None = None
    end: datetime | None = None
    sources: Sequence[str] = ()
    event_types: Sequence[str] = ()
    source_ip: str | None = None
    username: str | None = None
    search: str | None = None


def _apply_event_filter(stmt: Select, f: EventFilter) -> Select:
    if f.start is not None:
        stmt = stmt.where(EventRow.timestamp >= f.start)
    if f.end is not None:
        stmt = stmt.where(EventRow.timestamp < f.end)
    if f.sources:
        stmt = stmt.where(EventRow.source.in_(list(f.sources)))
    if f.event_types:
        stmt = stmt.where(EventRow.event_type.in_(list(f.event_types)))
    if f.source_ip:
        stmt = stmt.where(EventRow.source_ip == f.source_ip)
    if f.username:
        stmt = stmt.where(EventRow.username == f.username.lower())
    if f.search:
        # Bound parameter + autoescape: user input can never alter the SQL or act as a wildcard.
        stmt = stmt.where(
            func.lower(EventRow.description).contains(f.search.lower(), autoescape=True)
        )
    return stmt


def query_events(
    session: Session, f: EventFilter = EventFilter(), *, limit: int = 100, offset: int = 0
) -> list[NormalizedEvent]:
    limit = max(1, min(limit, MAX_PAGE_SIZE))
    stmt = _apply_event_filter(select(EventRow), f)
    stmt = stmt.order_by(EventRow.timestamp.desc(), EventRow.event_id).limit(limit).offset(offset)
    return [event_from_row(r) for r in session.scalars(stmt)]


def count_events(session: Session, f: EventFilter = EventFilter()) -> int:
    stmt = _apply_event_filter(select(func.count()).select_from(EventRow), f)
    return session.scalar(stmt) or 0


def _alert_event_ids(session: Session, alert_ids: Sequence[str]) -> dict[str, list[str]]:
    if not alert_ids:
        return {}
    rows = session.execute(
        select(alert_events.c.alert_id, alert_events.c.event_id)
        .where(alert_events.c.alert_id.in_(list(alert_ids)))
        .order_by(alert_events.c.alert_id, alert_events.c.position)
    )
    out: dict[str, list[str]] = {a: [] for a in alert_ids}
    for alert_id, event_id in rows:
        out[alert_id].append(event_id)
    return out


def list_alerts(
    session: Session, *, severity: str | None = None, rule_id: str | None = None
) -> list[Alert]:
    stmt = select(AlertRow).order_by(AlertRow.detected_at, AlertRow.alert_id)
    if severity:
        stmt = stmt.where(AlertRow.severity == severity)
    if rule_id:
        stmt = stmt.where(AlertRow.rule_id == rule_id)
    rows = list(session.scalars(stmt))
    ids = _alert_event_ids(session, [r.alert_id for r in rows])
    return [alert_from_row(r, ids[r.alert_id]) for r in rows]


@dataclass
class IncidentSummary:
    incident_id: str
    title: str
    severity: str
    risk_score: float
    risk_priority: str
    status: str
    assignee: str | None
    first_seen: datetime
    last_seen: datetime
    alert_count: int
    primary_entity: str


def list_incidents(session: Session, *, status: str | None = None) -> list[IncidentSummary]:
    alert_count = (
        select(AlertRow.incident_id, func.count().label("n"))
        .group_by(AlertRow.incident_id)
        .subquery()
    )
    stmt = (
        select(IncidentRow, InvestigationRow, alert_count.c.n)
        .join(InvestigationRow, InvestigationRow.incident_id == IncidentRow.incident_id)
        .outerjoin(alert_count, alert_count.c.incident_id == IncidentRow.incident_id)
        .order_by(IncidentRow.risk_score.desc(), IncidentRow.first_seen)
    )
    if status:
        stmt = stmt.where(InvestigationRow.status == status)
    return [
        IncidentSummary(
            incident_id=inc.incident_id,
            title=inc.title,
            severity=inc.severity,
            risk_score=inc.risk_score,
            risk_priority=inc.risk_priority,
            status=inv.status,
            assignee=inv.assignee,
            first_seen=inc.first_seen,
            last_seen=inc.last_seen,
            alert_count=n or 0,
            primary_entity=f"{inc.primary_entity_type}={inc.primary_entity_value}",
        )
        for inc, inv, n in session.execute(stmt)
    ]


@dataclass
class IncidentDetail:
    incident: Incident
    risk: RiskScore
    alerts: list[Alert]
    events: list[NormalizedEvent] = field(default_factory=list)


def resolve_incident_id(session: Session, prefix: str) -> str:
    """Accept a full ID or a unique prefix (convenient on the command line)."""
    prefix = prefix.strip()
    if not prefix:
        raise NotFoundError("incident ID is empty")
    matches = list(
        session.scalars(
            select(IncidentRow.incident_id)
            .where(IncidentRow.incident_id.startswith(prefix, autoescape=True))
            .limit(2)
        )
    )
    if not matches:
        raise NotFoundError(f"no incident matches '{prefix}'")
    if len(matches) > 1:
        raise NotFoundError(f"'{prefix}' is ambiguous; use more characters")
    return matches[0]


def get_incident_detail(session: Session, incident_id: str) -> IncidentDetail:
    row = session.get(IncidentRow, incident_id)
    if row is None:
        raise NotFoundError(f"incident not found: {incident_id}")
    alert_rows = list(
        session.scalars(
            select(AlertRow)
            .where(AlertRow.incident_id == incident_id)
            .order_by(AlertRow.detected_at, AlertRow.alert_id)
        )
    )
    event_ids_by_alert = _alert_event_ids(session, [a.alert_id for a in alert_rows])
    alerts = [alert_from_row(a, event_ids_by_alert[a.alert_id]) for a in alert_rows]

    all_ids = list(dict.fromkeys(eid for a in alerts for eid in a.event_ids))
    event_rows = (
        list(
            session.scalars(
                select(EventRow)
                .where(EventRow.event_id.in_(all_ids))
                .order_by(EventRow.timestamp, EventRow.event_id)
            )
        )
        if all_ids
        else []
    )
    events = [event_from_row(e) for e in event_rows]
    incident = incident_from_row(row, [a.alert_id for a in alerts], [e.event_id for e in events])
    return IncidentDetail(incident=incident, risk=risk_from_row(row), alerts=alerts, events=events)
