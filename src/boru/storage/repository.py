"""Persist analysis results.

``save_analysis`` is idempotent. Every ID in BÖRÜ is a content hash, so saving the
same analysis twice inserts nothing the second time, and re-running analysis on
overlapping logs only adds what is new. Existing investigation state (status, notes,
history) is never overwritten by a re-analysis.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from boru.core.analysis import AnalysisResult
from boru.core.logging import get_logger
from boru.correlation.sequences import SEQUENCE_RULES
from boru.detection.rules import ALL_RULES
from boru.storage.convert import alert_to_row, apply_incident, event_to_row, rule_to_row
from boru.storage.models import (
    AlertRow,
    EventRow,
    HistoryRow,
    IncidentRow,
    InvestigationRow,
    alert_events,
)

log = get_logger(__name__)

_CHUNK = 500  # stay well below SQLite's bound-parameter limit


@dataclass
class SaveSummary:
    new_events: int = 0
    existing_events: int = 0
    new_alerts: int = 0
    new_incidents: int = 0
    updated_incidents: int = 0


def _existing_ids(session: Session, column, ids: Sequence[str]) -> set[str]:
    found: set[str] = set()
    for start in range(0, len(ids), _CHUNK):
        chunk = ids[start : start + _CHUNK]
        found.update(session.scalars(select(column).where(column.in_(chunk))))
    return found


def sync_rules(session: Session, extra: Iterable[Any] = ()) -> None:
    """Upsert the rule catalogue so alerts can reference it by foreign key.

    ``extra`` holds rules loaded at runtime (Sigma); they are stored with kind "sigma".
    """
    for kind, classes in (("detection", ALL_RULES), ("sequence", SEQUENCE_RULES)):
        for rule_cls in classes:
            session.merge(rule_to_row(rule_cls, kind))
    for rule in extra:
        session.merge(rule_to_row(rule, getattr(rule, "kind", "detection")))


def save_analysis(
    session: Session, result: AnalysisResult, *, actor: str = "system"
) -> SaveSummary:
    summary = SaveSummary()
    sync_rules(session, result.sigma_rules)

    # -- events -------------------------------------------------------------------
    events = result.pipeline.events
    existing = _existing_ids(session, EventRow.event_id, [e.event_id for e in events])
    new_events = [event_to_row(e) for e in events if e.event_id not in existing]
    session.add_all(new_events)
    summary.new_events = len(new_events)
    summary.existing_events = len(existing)

    # -- incidents (before alerts: alerts reference them) ---------------------------
    incident_of_alert: dict[str, str] = {}
    for inc in result.incidents:
        risk = result.risk[inc.incident_id]
        for alert_id in inc.alert_ids:
            incident_of_alert[alert_id] = inc.incident_id
        row = session.get(IncidentRow, inc.incident_id)
        if row is None:
            row = apply_incident(IncidentRow(), inc, risk)
            row.investigation = InvestigationRow(status="new")
            row.investigation.history.append(
                HistoryRow(
                    actor=actor,
                    action="created",
                    new_value="new",
                    comment="Incident created by analysis.",
                )
            )
            session.add(row)
            summary.new_incidents += 1
        else:
            apply_incident(row, inc, risk)  # refresh scores/summary; keep investigation
            summary.updated_incidents += 1
    session.flush()

    # -- alerts + alert/event links -------------------------------------------------
    existing_alerts = _existing_ids(session, AlertRow.alert_id, [a.alert_id for a in result.alerts])
    links: list[dict] = []
    for alert in result.alerts:
        incident_id = incident_of_alert.get(alert.alert_id)
        if alert.alert_id in existing_alerts:
            row = session.get(AlertRow, alert.alert_id)
            if row is not None and row.incident_id != incident_id:
                row.incident_id = incident_id  # regrouped by a newer analysis
            continue
        session.add(alert_to_row(alert, incident_id))
        links.extend(
            {"alert_id": alert.alert_id, "event_id": eid, "position": pos}
            for pos, eid in enumerate(alert.event_ids)
        )
        summary.new_alerts += 1
    session.flush()
    for start in range(0, len(links), _CHUNK):
        session.execute(insert(alert_events), links[start : start + _CHUNK])

    log.info(
        "saved analysis: %d new events (%d existing), %d new alerts, %d new / %d updated incidents",
        summary.new_events,
        summary.existing_events,
        summary.new_alerts,
        summary.new_incidents,
        summary.updated_incidents,
    )
    return summary
