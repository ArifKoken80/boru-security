"""Explainable incident risk scoring.

score = sum(weight_i * normalized_i)        (weights sum to 100, normalized_i ∈ [0, 1])

Each factor is a small function that returns its normalized value, the raw value it
was derived from, and a sentence explaining it. Weights, priority thresholds, the
definition of "internal" networks and business hours are configurable in the
``scoring:`` section of ``config/rules.yaml``. See ``docs/risk-scoring.md``.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from pydantic import ValidationError as PydanticValidationError

from boru.core.exceptions import ConfigurationError
from boru.models.alert import Alert
from boru.models.event import EventType, NormalizedEvent, Severity
from boru.models.incident import Incident
from boru.models.risk import Priority, RiskFactor, RiskScore

DEFAULT_WEIGHTS: dict[str, float] = {
    "severity": 30,
    "independent_signals": 15,
    "affected_accounts": 15,
    "sequence_evidence": 10,
    "privileged_activity": 10,
    "activity_volume": 10,
    "off_hours": 5,
    "external_source": 5,
}

SEVERITY_VALUE: dict[Severity, float] = {
    Severity.INFO: 0.0,
    Severity.LOW: 0.25,
    Severity.MEDIUM: 0.5,
    Severity.HIGH: 0.75,
    Severity.CRITICAL: 1.0,
}

PRIVILEGED_EVENT_TYPES = {EventType.ADMIN_USER_CREATED, EventType.ADMIN_PRIVILEGE_CHANGE}


class ScoringConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    weights: dict[str, float] = Field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    priority_thresholds: dict[str, float] = Field(
        default_factory=lambda: {"medium": 20, "high": 40, "critical": 60}
    )
    internal_networks: tuple[str, ...] = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    business_start_hour: int = Field(default=7, ge=0, le=23)
    business_end_hour: int = Field(default=19, ge=1, le=24)
    utc_offset_hours: float = Field(default=0, ge=-12, le=14)
    weekdays_only: bool = True
    volume_saturation: int = Field(default=200, ge=2, description="Event count scoring 1.0.")
    accounts_saturation: int = Field(default=10, ge=2, description="Accounts scoring 1.0.")

    @field_validator("weights")
    @classmethod
    def _check_weights(cls, value: dict[str, float]) -> dict[str, float]:
        if set(value) != set(DEFAULT_WEIGHTS):
            missing = sorted(set(DEFAULT_WEIGHTS) - set(value))
            unknown = sorted(set(value) - set(DEFAULT_WEIGHTS))
            raise ValueError(
                f"weights must define exactly the known factors "
                f"(missing={missing}, unknown={unknown})"
            )
        if any(w < 0 for w in value.values()):
            raise ValueError("weights must be non-negative")
        if not math.isclose(sum(value.values()), 100, abs_tol=1e-6):
            raise ValueError(f"weights must sum to 100 (got {sum(value.values()):g})")
        return value

    @field_validator("priority_thresholds")
    @classmethod
    def _check_thresholds(cls, value: dict[str, float]) -> dict[str, float]:
        if set(value) != {"medium", "high", "critical"}:
            raise ValueError("priority_thresholds needs exactly: medium, high, critical")
        if not 0 < value["medium"] < value["high"] < value["critical"] <= 100:
            raise ValueError("priority_thresholds must satisfy 0 < medium < high < critical <= 100")
        return value

    @field_validator("internal_networks")
    @classmethod
    def _check_networks(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for net in value:
            ipaddress.ip_network(net)  # raises ValueError on invalid input
        return value

    @model_validator(mode="after")
    def _check_hours(self) -> ScoringConfig:
        if self.business_start_hour >= self.business_end_hour:
            raise ValueError("business_start_hour must be before business_end_hour")
        return self


@dataclass(frozen=True)
class _Context:
    incident: Incident
    alerts: list[Alert]
    events: list[NormalizedEvent]


FactorFn = Callable[["RiskScorer", _Context], tuple[float, Any, str]]


class RiskScorer:
    def __init__(self, config: ScoringConfig | None = None) -> None:
        self.config = config or ScoringConfig()
        self._internal = [ipaddress.ip_network(n) for n in self.config.internal_networks]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RiskScorer:
        section = data.get("scoring") or {}
        if not isinstance(section, Mapping):
            raise ConfigurationError("'scoring' must be a mapping")
        try:
            return cls(ScoringConfig(**section))
        except PydanticValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(x) for x in first["loc"]) or "scoring"
            raise ConfigurationError(f"scoring.{where}: {first['msg']}") from None

    # ---- public API ------------------------------------------------------------

    def score(
        self,
        incident: Incident,
        alerts_by_id: Mapping[str, Alert],
        events_by_id: Mapping[str, NormalizedEvent],
    ) -> RiskScore:
        ctx = _Context(
            incident=incident,
            alerts=[alerts_by_id[a] for a in incident.alert_ids if a in alerts_by_id],
            events=[events_by_id[e] for e in incident.event_ids if e in events_by_id],
        )
        factors = []
        for name, fn in _FACTORS.items():
            weight = self.config.weights[name]
            normalized, raw, explanation = fn(self, ctx)
            normalized = min(max(normalized, 0.0), 1.0)
            factors.append(
                RiskFactor(
                    name=name,
                    weight=weight,
                    raw_value=raw,
                    normalized=round(normalized, 4),
                    points=round(weight * normalized, 2),
                    explanation=explanation,
                )
            )
        total = round(sum(f.points for f in factors), 1)
        priority = self._priority(total)
        top = sorted((f for f in factors if f.points > 0), key=lambda f: -f.points)[:3]
        summary = (
            f"Score {total:g}/100 ({priority} priority). Main contributors: "
            + ", ".join(f"{f.name} (+{f.points:g})" for f in top)
            + "."
            if top
            else f"Score {total:g}/100 ({priority} priority). No risk factors present."
        )
        return RiskScore(
            incident_id=incident.incident_id,
            score=total,
            priority=priority,
            factors=factors,
            summary=summary,
        )

    def score_all(
        self,
        incidents: Sequence[Incident],
        alerts: Sequence[Alert],
        events: Sequence[NormalizedEvent],
    ) -> dict[str, RiskScore]:
        alerts_by_id = {a.alert_id: a for a in alerts}
        events_by_id = {e.event_id: e for e in events}
        return {i.incident_id: self.score(i, alerts_by_id, events_by_id) for i in incidents}

    # ---- helpers ---------------------------------------------------------------

    def _priority(self, score: float) -> Priority:
        t = self.config.priority_thresholds
        if score >= t["critical"]:
            return "critical"
        if score >= t["high"]:
            return "high"
        if score >= t["medium"]:
            return "medium"
        return "low"

    def is_internal(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in self._internal)

    def in_business_hours(self, event: NormalizedEvent) -> bool:
        c = self.config
        local = event.timestamp + timedelta(hours=c.utc_offset_hours)
        if c.weekdays_only and local.weekday() >= 5:
            return False
        return c.business_start_hour <= local.hour < c.business_end_hour


# ---- factors ---------------------------------------------------------------------


def _severity(scorer: RiskScorer, ctx: _Context) -> tuple[float, Any, str]:
    sev = ctx.incident.severity
    return SEVERITY_VALUE[sev], sev.value, f"Highest alert severity is {sev.value}."


def _independent_signals(scorer: RiskScorer, ctx: _Context) -> tuple[float, Any, str]:
    n = len(ctx.incident.rule_ids)
    value = min(1.0, (n - 1) / 2)  # 1 rule -> 0, 2 -> 0.5, 3+ -> 1
    if n == 1:
        return value, n, "Only one rule fired; no independent corroboration."
    return value, n, f"{n} different rules fired on the same entity, corroborating each other."


def _affected_accounts(scorer: RiskScorer, ctx: _Context) -> tuple[float, Any, str]:
    accounts = {e.username for e in ctx.events if e.username}
    k = len(accounts)
    value = min(1.0, max(k - 1, 0) / (scorer.config.accounts_saturation - 1))
    return value, k, f"{k} distinct account(s) appear in the related events."


SEQUENCE_CORRELATION_TYPES = frozenset({"temporal", "temporal_ordered"})


def _is_sequence(alert: Alert) -> bool:
    """Built-in sequence rules, and Sigma correlations that require several rules in time."""
    return alert.rule_id.startswith("BORU-CORR-") or (
        alert.evidence.get("correlation_type") in SEQUENCE_CORRELATION_TYPES
    )


def _sequence_evidence(scorer: RiskScorer, ctx: _Context) -> tuple[float, Any, str]:
    seq = sorted({a.rule_id for a in ctx.alerts if _is_sequence(a)})
    if seq:
        return 1.0, seq, f"Multi-stage sequence detected ({', '.join(seq)})."
    return 0.0, [], "No multi-stage sequence detected."


def _privileged_activity(scorer: RiskScorer, ctx: _Context) -> tuple[float, Any, str]:
    found = sorted(
        {e.event_type.value for e in ctx.events if e.event_type in PRIVILEGED_EVENT_TYPES}
    )
    if found:
        return 1.0, found, f"Account creation or privilege change involved: {', '.join(found)}."
    return 0.0, [], "No account creation or privilege change involved."


def _activity_volume(scorer: RiskScorer, ctx: _Context) -> tuple[float, Any, str]:
    n = len(ctx.incident.event_ids)
    value = math.log10(max(n, 1)) / math.log10(scorer.config.volume_saturation)
    return (
        value,
        n,
        (f"{n} related event(s) (log scale; {scorer.config.volume_saturation} or more = maximum)."),
    )


def _off_hours(scorer: RiskScorer, ctx: _Context) -> tuple[float, Any, str]:
    if not ctx.events:
        return 0.0, 0.0, "No events available to evaluate timing."
    off = sum(not scorer.in_business_hours(e) for e in ctx.events)
    share = off / len(ctx.events)
    return (
        share,
        round(share, 2),
        (f"{off} of {len(ctx.events)} related events occurred outside business hours."),
    )


def _external_source(scorer: RiskScorer, ctx: _Context) -> tuple[float, Any, str]:
    external = sorted(ip for ip in ctx.incident.source_ips if not scorer.is_internal(ip))
    if external:
        return 1.0, external, f"Activity involves non-internal source IP(s): {', '.join(external)}."
    return 0.0, [], "All source IPs are within configured internal networks."


_FACTORS: dict[str, FactorFn] = {
    "severity": _severity,
    "independent_signals": _independent_signals,
    "affected_accounts": _affected_accounts,
    "sequence_evidence": _sequence_evidence,
    "privileged_activity": _privileged_activity,
    "activity_volume": _activity_volume,
    "off_hours": _off_hours,
    "external_source": _external_source,
}
assert set(_FACTORS) == set(DEFAULT_WEIGHTS)
