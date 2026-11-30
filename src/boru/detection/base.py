"""Detection rule base class.

A rule is a small class with:
- static metadata (ID, name, description, MITRE ATT&CK mapping, recommended actions),
- a ``Params`` Pydantic model holding its tunable parameters (validated, no extras),
- ``evaluate(events) -> list[Alert]``: a pure function of the events it receives.

Rules never touch the database or the network, which makes them trivial to test.
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from collections.abc import Sequence
from datetime import timedelta
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field

from boru.models.alert import Alert, EntityType
from boru.models.event import NormalizedEvent, Severity


class RuleParams(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class WindowParams(RuleParams):
    threshold: int = Field(ge=2)
    window_minutes: float = Field(gt=0, le=24 * 60)

    @property
    def window(self) -> timedelta:
        return timedelta(minutes=self.window_minutes)


class DetectionRule(ABC):
    rule_id: ClassVar[str]
    name: ClassVar[str]
    description: ClassVar[str]
    default_severity: ClassVar[Severity]
    mitre_attack: ClassVar[tuple[str, ...]] = ()
    recommended_actions: ClassVar[tuple[str, ...]] = ()
    Params: ClassVar[type[RuleParams]] = RuleParams

    def __init__(self, params: RuleParams | None = None, severity: Severity | None = None):
        self.params = params if params is not None else self.Params()
        if not isinstance(self.params, self.Params):
            raise TypeError(f"{self.rule_id} expects {self.Params.__name__}")
        self.severity = severity or self.default_severity

    @abstractmethod
    def evaluate(self, events: Sequence[NormalizedEvent]) -> list[Alert]:
        """Return alerts for ``events`` (sorted by timestamp)."""

    def make_alert(
        self,
        related: Sequence[NormalizedEvent],
        *,
        detected_at_event: NormalizedEvent,
        entity_type: EntityType,
        entity_value: str,
        reason: str,
        evidence: dict[str, Any],
        severity: Severity | None = None,
    ) -> Alert:
        ordered = sorted({e.event_id: e for e in related}.values(), key=lambda e: e.timestamp)
        event_ids = [e.event_id for e in ordered]
        digest = hashlib.sha256(f"{self.rule_id}|{'|'.join(sorted(event_ids))}".encode())
        return Alert(
            alert_id=f"alr_{digest.hexdigest()[:20]}",
            rule_id=self.rule_id,
            rule_name=self.name,
            description=self.description,
            severity=severity or self.severity,
            detected_at=detected_at_event.timestamp,
            window_start=ordered[0].timestamp,
            window_end=ordered[-1].timestamp,
            entity_type=entity_type,
            entity_value=entity_value,
            event_ids=event_ids,
            reason=reason,
            evidence=evidence,
            recommended_actions=list(self.recommended_actions),
            mitre_attack=list(self.mitre_attack),
        )
