"""Alert model produced by the detection engine.

An alert is a *risk indicator*: a pattern that deserves an analyst's attention,
backed by evidence. It is NOT a confirmed incident. Confirmation happens during
investigation (Phase 7+), where an analyst can mark it resolved or false positive.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from boru.models.event import Severity

EntityType = Literal["source_ip", "username"]


class Alert(BaseModel):
    model_config = ConfigDict(frozen=True)

    alert_id: str = Field(description="Deterministic: hash of rule ID + related event IDs.")
    rule_id: str
    rule_name: str
    description: str = Field(description="What the rule looks for, in general terms.")
    severity: Severity

    detected_at: AwareDatetime = Field(
        description="Event time at which the rule condition was first met (event time, "
        "not wall-clock time, so results are reproducible)."
    )
    window_start: AwareDatetime
    window_end: AwareDatetime

    entity_type: EntityType
    entity_value: str
    event_ids: list[str] = Field(min_length=1)

    reason: str = Field(description="Why this alert fired, with the concrete numbers.")
    evidence: dict[str, Any] = Field(default_factory=dict)
    recommended_actions: list[str] = Field(default_factory=list)
    mitre_attack: list[str] = Field(default_factory=list, description="ATT&CK technique IDs.")
