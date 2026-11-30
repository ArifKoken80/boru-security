"""Aggregate queries for the dashboard.

Counting and grouping happen in SQL. Time bucketing (hour/day) is done by the caller
in pandas on a narrow column projection, because date truncation is not portable
between SQLite and PostgreSQL; the projection is capped to keep memory bounded.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from boru.storage.models import AlertRow, EventRow, IncidentRow, InvestigationRow, RuleRow
from boru.storage.queries import EventFilter, _apply_event_filter

MAX_FRAME_ROWS = 200_000
OPEN_STATUSES = ("new", "investigating")


def overview(session: Session) -> dict[str, Any]:
    alerts_by_severity = dict(
        session.execute(select(AlertRow.severity, func.count()).group_by(AlertRow.severity)).all()
    )
    incidents = session.execute(
        select(IncidentRow.risk_priority, IncidentRow.source_ips, InvestigationRow.status).join(
            InvestigationRow, InvestigationRow.incident_id == IncidentRow.incident_id
        )
    ).all()
    high_risk_sources = {
        ip
        for priority, ips, status in incidents
        if priority in ("high", "critical") and status in OPEN_STATUSES
        for ip in ips or []
    }
    return {
        "total_events": session.scalar(select(func.count()).select_from(EventRow)) or 0,
        "total_alerts": sum(alerts_by_severity.values()),
        "alerts_by_severity": alerts_by_severity,
        "total_incidents": len(incidents),
        "open_incidents": sum(status in OPEN_STATUSES for _, _, status in incidents),
        "high_priority_open": sum(
            p in ("high", "critical") and s in OPEN_STATUSES for p, _, s in incidents
        ),
        "incidents_by_priority": _count(p for p, _, _ in incidents),
        "incidents_by_status": _count(s for _, _, s in incidents),
        "high_risk_sources": sorted(high_risk_sources),
    }


def _count(values) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


def time_bounds(session: Session) -> tuple[datetime | None, datetime | None]:
    # func.min/max keep the column type, so UTCDateTime still returns aware UTC values.
    lo, hi = session.execute(
        select(func.min(EventRow.timestamp), func.max(EventRow.timestamp))
    ).one()
    return lo, hi


def event_frame(session: Session, f: EventFilter | None = None) -> list[dict[str, Any]]:
    """Narrow projection of events for charting (capped)."""
    f = f or EventFilter()
    stmt = select(
        EventRow.timestamp,
        EventRow.source,
        EventRow.event_type,
        EventRow.category,
        EventRow.outcome,
        EventRow.severity,
        EventRow.source_ip,
        EventRow.username,
    )
    stmt = _apply_event_filter(stmt, f).order_by(EventRow.timestamp).limit(MAX_FRAME_ROWS)
    return [dict(r._mapping) for r in session.execute(stmt)]


def top_sources(
    session: Session, f: EventFilter | None = None, limit: int = 10
) -> list[dict[str, Any]]:
    f = f or EventFilter()
    failures = func.sum(case((EventRow.outcome == "failure", 1), else_=0))
    stmt = select(
        EventRow.source_ip,
        func.count().label("events"),
        failures.label("failures"),
        func.count(func.distinct(EventRow.username)).label("accounts"),
    ).where(EventRow.source_ip.is_not(None))
    stmt = (
        _apply_event_filter(stmt, f)
        .group_by(EventRow.source_ip)
        .order_by(failures.desc(), func.count().desc())
        .limit(limit)
    )
    return [dict(r._mapping) for r in session.execute(stmt)]


def alert_frame(session: Session) -> list[dict[str, Any]]:
    stmt = select(
        AlertRow.alert_id,
        AlertRow.detected_at,
        AlertRow.rule_id,
        AlertRow.rule_name,
        AlertRow.severity,
        AlertRow.entity_type,
        AlertRow.entity_value,
        AlertRow.incident_id,
        AlertRow.reason,
    ).order_by(AlertRow.detected_at.desc())
    return [dict(r._mapping) for r in session.execute(stmt)]


def rule_catalog(session: Session) -> list[dict[str, Any]]:
    counts = (
        select(AlertRow.rule_id, func.count().label("alerts")).group_by(AlertRow.rule_id).subquery()
    )
    stmt = (
        select(
            RuleRow.rule_id,
            RuleRow.kind,
            RuleRow.name,
            RuleRow.default_severity,
            RuleRow.mitre_attack,
            func.coalesce(counts.c.alerts, 0).label("alerts"),
        )
        .outerjoin(counts, counts.c.rule_id == RuleRow.rule_id)
        .order_by(RuleRow.rule_id)
    )
    return [dict(r._mapping) for r in session.execute(stmt)]
