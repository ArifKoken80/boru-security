"""Correlated incident model produced by BÖRÜ Trace.

An incident groups alerts that are likely part of the same activity: they share an
entity (source IP or account) and occur close together in time. Every alert belongs
to exactly one incident; an alert with no related alerts forms its own incident.

Like alerts, incidents are *candidates for investigation*, not confirmed breaches.
"""

from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from boru.models.event import Severity


class TimelineEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    timestamp: AwareDatetime
    kind: Literal["alert"]
    ref_id: str
    severity: Severity
    summary: str


class CorrelationLink(BaseModel):
    """Why two alerts were placed in the same incident."""

    model_config = ConfigDict(frozen=True)

    alert_a: str
    alert_b: str
    entity_type: str
    entity_value: str
    gap_minutes: float
    explanation: str


class Incident(BaseModel):
    model_config = ConfigDict(frozen=True)

    incident_id: str = Field(description="Deterministic: hash of member alert IDs.")
    title: str
    severity: Severity = Field(description="Highest severity among member alerts.")
    first_seen: AwareDatetime
    last_seen: AwareDatetime

    primary_entity_type: str
    primary_entity_value: str
    source_ips: list[str]
    usernames: list[str]

    alert_ids: list[str] = Field(min_length=1)
    rule_ids: list[str]
    event_ids: list[str]
    links: list[CorrelationLink] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)
    summary: str = Field(description="Plain-language explanation of the grouping.")

    @property
    def alert_count(self) -> int:
        return len(self.alert_ids)
