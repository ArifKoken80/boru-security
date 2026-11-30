"""Investigation workflow domain models."""

from __future__ import annotations

from enum import StrEnum

from pydantic import AwareDatetime, BaseModel, ConfigDict


class InvestigationStatus(StrEnum):
    NEW = "new"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"

    @property
    def is_closed(self) -> bool:
        return self in CLOSED_STATUSES


CLOSED_STATUSES = frozenset({InvestigationStatus.RESOLVED, InvestigationStatus.FALSE_POSITIVE})

# Allowed transitions. Closed investigations can only be reopened into "investigating",
# so a reopened case always gets a fresh look and a new closing justification.
ALLOWED_TRANSITIONS: dict[InvestigationStatus, frozenset[InvestigationStatus]] = {
    InvestigationStatus.NEW: frozenset(
        {InvestigationStatus.INVESTIGATING, InvestigationStatus.FALSE_POSITIVE}
    ),
    InvestigationStatus.INVESTIGATING: frozenset(
        {InvestigationStatus.RESOLVED, InvestigationStatus.FALSE_POSITIVE}
    ),
    InvestigationStatus.RESOLVED: frozenset({InvestigationStatus.INVESTIGATING}),
    InvestigationStatus.FALSE_POSITIVE: frozenset({InvestigationStatus.INVESTIGATING}),
}


class Note(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: int
    author: str
    body: str
    created_at: AwareDatetime


class HistoryEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: int
    changed_at: AwareDatetime
    actor: str
    action: str
    old_value: str | None = None
    new_value: str | None = None
    comment: str | None = None


class InvestigationView(BaseModel):
    model_config = ConfigDict(frozen=True)

    incident_id: str
    status: InvestigationStatus
    assignee: str | None
    resolution: str | None
    opened_at: AwareDatetime
    updated_at: AwareDatetime
    closed_at: AwareDatetime | None
    notes: list[Note]
    history: list[HistoryEntry]

    @property
    def allowed_transitions(self) -> list[InvestigationStatus]:
        return sorted(ALLOWED_TRANSITIONS[self.status])
