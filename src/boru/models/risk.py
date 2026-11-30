"""Explainable risk score attached to an incident.

The score is a weighted sum of normalized factors. It is a *triage priority*, a way
to decide what to look at first. It is NOT a probability that an incident is
malicious, and it has not been statistically validated.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Priority = Literal["low", "medium", "high", "critical"]

DISCLAIMER = (
    "Risk score is a heuristic triage priority (0-100) computed from weighted indicators. "
    "It is not a probability of compromise and has not been statistically validated. "
    "An incident is confirmed only through investigation."
)


class RiskFactor(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    weight: float = Field(description="Maximum points this factor can contribute.")
    raw_value: Any = Field(description="The observed value, before normalization.")
    normalized: float = Field(ge=0, le=1, description="Observed value mapped to 0..1.")
    points: float = Field(description="weight * normalized")
    explanation: str


class RiskScore(BaseModel):
    model_config = ConfigDict(frozen=True)

    incident_id: str
    score: float = Field(ge=0, le=100)
    priority: Priority
    factors: list[RiskFactor]
    summary: str
    disclaimer: str = DISCLAIMER
