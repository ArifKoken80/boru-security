"""Conversion between Pydantic domain models and ORM rows."""

from __future__ import annotations

from collections.abc import Sequence

from boru.detection.base import DetectionRule
from boru.models.alert import Alert
from boru.models.event import NormalizedEvent, Provenance
from boru.models.incident import CorrelationLink, Incident, TimelineEntry
from boru.models.risk import RiskScore
from boru.storage.models import AlertRow, EventRow, IncidentRow, RuleRow


def event_to_row(e: NormalizedEvent) -> EventRow:
    return EventRow(
        event_id=e.event_id,
        timestamp=e.timestamp,
        source=e.source,
        event_type=e.event_type.value,
        category=e.category.value,
        outcome=e.outcome.value,
        severity=e.severity.value,
        source_ip=e.source_ip,
        source_port=e.source_port,
        destination_ip=e.destination_ip,
        destination_port=e.destination_port,
        protocol=e.protocol,
        username=e.username,
        target_username=e.target_username,
        hostname=e.hostname,
        resource=e.resource,
        description=e.description,
        raw_event=e.raw_event,
        extra=e.metadata,
        source_file=e.provenance.source_file,
        source_location=e.provenance.location,
        fingerprint=e.provenance.fingerprint,
        timezone_assumed=e.provenance.timezone_assumed,
    )


def event_from_row(r: EventRow) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=r.event_id,
        timestamp=r.timestamp,
        source=r.source,
        event_type=r.event_type,
        outcome=r.outcome,
        severity=r.severity,
        source_ip=r.source_ip,
        source_port=r.source_port,
        destination_ip=r.destination_ip,
        destination_port=r.destination_port,
        protocol=r.protocol,
        username=r.username,
        target_username=r.target_username,
        hostname=r.hostname,
        resource=r.resource,
        description=r.description,
        raw_event=r.raw_event,
        metadata=r.extra or {},
        provenance=Provenance(
            source_file=r.source_file,
            location=r.source_location,
            fingerprint=r.fingerprint,
            timezone_assumed=r.timezone_assumed,
        ),
    )


def rule_to_row(rule_cls: type[DetectionRule], kind: str) -> RuleRow:
    return RuleRow(
        rule_id=rule_cls.rule_id,
        kind=kind,
        name=rule_cls.name,
        description=rule_cls.description,
        default_severity=rule_cls.default_severity.value,
        mitre_attack=list(rule_cls.mitre_attack),
    )


def alert_to_row(a: Alert, incident_id: str | None) -> AlertRow:
    return AlertRow(
        alert_id=a.alert_id,
        rule_id=a.rule_id,
        incident_id=incident_id,
        rule_name=a.rule_name,
        description=a.description,
        severity=a.severity.value,
        detected_at=a.detected_at,
        window_start=a.window_start,
        window_end=a.window_end,
        entity_type=a.entity_type,
        entity_value=a.entity_value,
        reason=a.reason,
        evidence=a.evidence,
        recommended_actions=a.recommended_actions,
        mitre_attack=a.mitre_attack,
    )


def alert_from_row(r: AlertRow, event_ids: Sequence[str]) -> Alert:
    return Alert(
        alert_id=r.alert_id,
        rule_id=r.rule_id,
        rule_name=r.rule_name,
        description=r.description,
        severity=r.severity,
        detected_at=r.detected_at,
        window_start=r.window_start,
        window_end=r.window_end,
        entity_type=r.entity_type,
        entity_value=r.entity_value,
        event_ids=list(event_ids),
        reason=r.reason,
        evidence=r.evidence or {},
        recommended_actions=r.recommended_actions or [],
        mitre_attack=r.mitre_attack or [],
    )


def apply_incident(row: IncidentRow, inc: Incident, risk: RiskScore) -> IncidentRow:
    """Copy incident + risk fields onto a (new or existing) row."""
    row.incident_id = inc.incident_id
    row.title = inc.title
    row.severity = inc.severity.value
    row.first_seen = inc.first_seen
    row.last_seen = inc.last_seen
    row.primary_entity_type = inc.primary_entity_type
    row.primary_entity_value = inc.primary_entity_value
    row.source_ips = inc.source_ips
    row.usernames = inc.usernames
    row.rule_ids = inc.rule_ids
    row.links = [link.model_dump(mode="json") for link in inc.links]
    row.timeline = [entry.model_dump(mode="json") for entry in inc.timeline]
    row.summary = inc.summary
    row.risk_score = risk.score
    row.risk_priority = risk.priority
    row.risk = risk.model_dump(mode="json")
    return row


def incident_from_row(
    r: IncidentRow, alert_ids: Sequence[str], event_ids: Sequence[str]
) -> Incident:
    return Incident(
        incident_id=r.incident_id,
        title=r.title,
        severity=r.severity,
        first_seen=r.first_seen,
        last_seen=r.last_seen,
        primary_entity_type=r.primary_entity_type,
        primary_entity_value=r.primary_entity_value,
        source_ips=r.source_ips or [],
        usernames=r.usernames or [],
        alert_ids=list(alert_ids),
        rule_ids=r.rule_ids or [],
        event_ids=list(event_ids),
        links=[CorrelationLink.model_validate(x) for x in r.links or []],
        timeline=[TimelineEntry.model_validate(x) for x in r.timeline or []],
        summary=r.summary,
    )


def risk_from_row(r: IncidentRow) -> RiskScore:
    return RiskScore.model_validate(r.risk)
