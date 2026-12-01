"""Sigma v2 correlation rules (``correlation:`` documents).

Supported types:

``event_count``       events matched by the referenced rules, per group, within ``timespan``
``value_count``       distinct values of ``condition.field``, per group, within ``timespan``
``temporal``          every referenced rule matched within ``timespan`` (any order)
``temporal_ordered``  the referenced rules matched in the listed order within ``timespan``

``group-by`` fields are resolved like detection fields (normalized, metadata, raw record).
Conditions support ``gt`` and ``gte``. ``aliases`` and correlations that reference other
correlations are not supported; such rules are skipped with a reason.

``generate`` (default false, as in the specification) decides whether the referenced
detection rules also raise alerts of their own.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

from boru.detection.base import DetectionRule
from boru.detection.windows import split_bursts, window_scan
from boru.models.alert import Alert
from boru.models.event import NormalizedEvent, Severity
from boru.sigma.matcher import Document
from boru.sigma.rule import (
    SigmaRule,
    SigmaRuleError,
    _entity,
    _entity_type_for,
    _parse_timeframe,
    common_metadata,
)

TYPES = ("event_count", "value_count", "temporal", "temporal_ordered")


@dataclass
class _Hit:
    event: NormalizedEvent
    doc: Document
    rules: set[int]  # indexes of the referenced rules this event matched


@dataclass
class SigmaCorrelationRule(DetectionRule):
    rule_id: str = ""
    name: str = ""
    description: str = ""
    default_severity: Severity = Severity.MEDIUM
    mitre_attack: tuple[str, ...] = ()
    recommended_actions: tuple[str, ...] = ()
    sigma_id: str = ""
    path: str = ""
    corr_type: str = "event_count"
    bases: list[SigmaRule] = field(default_factory=list)
    group_by: list[str] = field(default_factory=list)
    timespan: timedelta = timedelta(hours=1)
    threshold: int = 1
    value_field: str | None = None
    generate: bool = False
    kind: str = "sigma"

    def __post_init__(self) -> None:
        self.severity = self.default_severity
        self.params = None

    # Duck-typed like SigmaRule so `boru sigma list` can show it.
    @property
    def source_filter(self):
        from boru.sigma.rule import SourceFilter

        sources = (
            set().union(*(b.source_filter.sources for b in self.bases)) if self.bases else set()
        )
        return SourceFilter(frozenset(sources))

    @property
    def condition_text(self) -> str:
        names = ", ".join(b.reference_name or b.sigma_id or b.name for b in self.bases)
        what = {
            "event_count": f"count >= {self.threshold}",
            "value_count": f"distinct {self.value_field} >= {self.threshold}",
            "temporal": "all rules",
            "temporal_ordered": "rules in order",
        }[self.corr_type]
        by = f" by {', '.join(self.group_by)}" if self.group_by else ""
        return f"{self.corr_type}({names}){by}: {what} within {self._span_text()}"

    def _span_text(self) -> str:
        return f"{self.timespan.total_seconds() / 60:g} min"

    # ---- evaluation -------------------------------------------------------------------

    def _hits(self, events: Sequence[NormalizedEvent]) -> list[_Hit]:
        hits: dict[str, _Hit] = {}
        for index, rule in enumerate(self.bases):
            for event in events:
                doc = rule._matches(event)
                if doc is None:
                    continue
                hit = hits.setdefault(event.event_id, _Hit(event, doc, set()))
                hit.rules.add(index)
        return sorted(hits.values(), key=lambda h: (h.event.timestamp, h.event.event_id))

    def _group_key(self, hit: _Hit) -> tuple[str, ...] | None:
        values = tuple(str(hit.doc.get(f.lower())) for f in self.group_by)
        return None if any(v in ("None", "") for v in values) else values

    def evaluate(self, events: Sequence[NormalizedEvent]) -> list[Alert]:
        groups: dict[tuple[str, ...], list[_Hit]] = {}
        for hit in self._hits(events):
            key = self._group_key(hit)
            if key is not None:
                groups.setdefault(key, []).append(hit)

        alerts = []
        for key, hits in groups.items():
            by_id = {h.event.event_id: h for h in hits}
            for burst in split_bursts([h.event for h in hits], self.timespan):
                found = self._check(burst, by_id)
                if found is None:
                    continue
                trigger, related, observed = found
                alerts.append(self._alert(key, trigger, related, observed))
        return alerts

    def _check(self, burst, by_id) -> tuple[NormalizedEvent, list, int] | None:
        if self.corr_type == "temporal_ordered":
            return self._ordered(burst, by_id)
        if self.corr_type == "event_count":
            measure, need = len, self.threshold
        elif self.corr_type == "value_count":
            f = (self.value_field or "").lower()

            def measure(win):
                return len({str(by_id[e.event_id].doc.get(f)) for e in win} - {"None", ""})

            need = self.threshold
        else:  # temporal

            def measure(win):
                return len(set().union(*(by_id[e.event_id].rules for e in win)))

            need = len(self.bases)
        scan = window_scan(burst, self.timespan, need, measure)
        if not scan.crossed:
            return None
        return burst[scan.crossed_index], burst, scan.max_value

    def _ordered(self, burst, by_id) -> tuple[NormalizedEvent, list, int] | None:
        for start, first in enumerate(burst):
            if 0 not in by_id[first.event_id].rules:
                continue
            deadline = first.timestamp + self.timespan
            chosen, step = [first], 1
            for event in burst[start + 1 :]:
                if event.timestamp > deadline:
                    break
                if step in by_id[event.event_id].rules:
                    chosen.append(event)
                    step += 1
                    if step == len(self.bases):
                        related = [
                            e for e in burst if first.timestamp <= e.timestamp <= event.timestamp
                        ]
                        return event, related, len(self.bases)
            if len(self.bases) == 1:
                return first, [first], 1
        return None

    def _alert(self, key, trigger, related, observed) -> Alert:
        if len(key) == 1:
            entity_type, entity_value = _entity_type_for(key[0]), key[0]
        else:
            entity_type, entity_value = _entity(trigger) or ("source_ip", "unknown")
        group = (
            ", ".join(f"{f}={v}" for f, v in zip(self.group_by, key, strict=True)) or "all events"
        )
        detail = {
            "event_count": f"{observed} matching events",
            "value_count": f"{observed} distinct {self.value_field} values",
            "temporal": f"all {observed} referenced rules matched",
            "temporal_ordered": f"the {observed} referenced rules matched in order",
        }[self.corr_type]
        return self.make_alert(
            related,
            detected_at_event=trigger,
            entity_type=entity_type,
            entity_value=entity_value,
            reason=(
                f"Sigma correlation '{self.name}' ({self.corr_type}): {detail} for {group} "
                f"within {self._span_text()}."
            ),
            evidence={
                "sigma_id": self.sigma_id,
                "sigma_file": Path(self.path).name,
                "correlation_type": self.corr_type,
                "referenced_rules": [b.rule_id for b in self.bases],
                "group": dict(zip(self.group_by, key, strict=True)),
                "observed": observed,
                "timespan_minutes": self.timespan.total_seconds() / 60,
            },
        )


def correlation_from_document(
    doc: dict[str, Any], path: Path, lookup: Mapping[str, SigmaRule]
) -> SigmaCorrelationRule:
    corr = doc.get("correlation")
    if not isinstance(corr, dict):
        raise SigmaRuleError("'correlation' must be a mapping")
    corr_type = str(corr.get("type", "")).lower()
    if corr_type not in TYPES:
        raise SigmaRuleError(f"unsupported correlation type '{corr_type}' (supported: {TYPES})")
    if corr.get("aliases"):
        raise SigmaRuleError("correlation 'aliases' are not supported")

    refs = corr.get("rules")
    if isinstance(refs, str):
        refs = [refs]
    if not isinstance(refs, list) or not refs:
        raise SigmaRuleError("correlation needs a non-empty 'rules' list")
    bases = []
    for ref in refs:
        rule = lookup.get(str(ref))
        if rule is None:
            raise SigmaRuleError(
                f"referenced rule '{ref}' not found (or itself a correlation, which is not "
                "supported)"
            )
        bases.append(rule)
    if corr_type in ("temporal", "temporal_ordered") and len(bases) < 2:
        raise SigmaRuleError(f"{corr_type} needs at least two referenced rules")

    group_by = corr.get("group-by") or []
    if isinstance(group_by, str):
        group_by = [group_by]
    if not isinstance(group_by, list) or not all(isinstance(g, str) for g in group_by):
        raise SigmaRuleError("'group-by' must be a list of field names")
    if "timespan" not in corr:
        raise SigmaRuleError("correlation needs a 'timespan'")
    timespan = _parse_timeframe(corr["timespan"])

    threshold, value_field = 1, None
    if corr_type in ("event_count", "value_count"):
        condition = corr.get("condition")
        if not isinstance(condition, dict):
            raise SigmaRuleError("event_count / value_count need a 'condition' mapping")
        ops = {k: v for k, v in condition.items() if k != "field"}
        if set(ops) - {"gt", "gte"} or len(ops) != 1:
            raise SigmaRuleError("only a single 'gt' or 'gte' condition is supported")
        ((op, raw),) = ops.items()
        try:
            value = int(raw)
        except (TypeError, ValueError):
            raise SigmaRuleError(f"condition value must be an integer, got {raw!r}") from None
        threshold = max(value + 1 if op == "gt" else value, 1)
        if corr_type == "value_count":
            value_field = condition.get("field")
            if not value_field:
                raise SigmaRuleError("value_count needs 'condition.field'")

    return SigmaCorrelationRule(
        **common_metadata(doc),
        path=str(path),
        corr_type=corr_type,
        bases=bases,
        group_by=group_by,
        timespan=timespan,
        threshold=threshold,
        value_field=value_field,
        generate=bool(corr.get("generate", False)),
    )
