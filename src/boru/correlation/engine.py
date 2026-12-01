"""BÖRÜ Trace: sequence detection + alert-to-incident grouping.

Grouping algorithm
------------------
1. For each alert, collect its *entity keys*: the alert's own entity plus the source IP
   and username of every related event. (A login alert about user ``deniz.kaya`` also
   carries the IP the login came from, so it can meet a firewall alert about that IP.)
2. For each entity key, walk its alerts in time order. Two alerts are linked when the
   gap between them is at most ``window_minutes``.
3. Linked alerts are merged with union-find, so grouping is transitive:
   A~B (same IP) and B~C (same user) puts A, B and C in one incident.
4. Each merge records a ``CorrelationLink`` explaining exactly which entity and time
   gap caused it. Only merges that join two different groups are recorded, so the
   links form a minimal explanation (a spanning tree) of the incident.

Complexity is O(n log n) in the number of alerts (sorting per key), not O(n²).
"""

from __future__ import annotations

import hashlib
import ipaddress
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic import ValidationError as PydanticValidationError

from boru.core.exceptions import ConfigurationError
from boru.correlation.sequences import SEQUENCE_RULES
from boru.detection.base import DetectionRule
from boru.detection.engine import RuleRun, build_rules, load_config_file, run_rules
from boru.models.alert import Alert
from boru.models.event import NormalizedEvent
from boru.models.incident import CorrelationLink, Incident, TimelineEntry

EntityKey = tuple[str, str]


class GroupingParams(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    window_minutes: float = Field(default=120, gt=0, le=7 * 24 * 60)
    shared_ips: tuple[str, ...] = Field(
        default=(),
        description="CIDRs of shared infrastructure (NAT, proxies, jump hosts). Addresses in "
        "these networks never link alerts, because many unrelated users share them.",
    )

    @field_validator("shared_ips")
    @classmethod
    def _valid_networks(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for net in value:
            ipaddress.ip_network(net, strict=False)
        return value

    @property
    def window(self) -> timedelta:
        return timedelta(minutes=self.window_minutes)

    @property
    def shared_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [ipaddress.ip_network(n, strict=False) for n in self.shared_ips]


@dataclass
class CorrelationResult:
    sequence_alerts: list[Alert] = field(default_factory=list)
    incidents: list[Incident] = field(default_factory=list)
    runs: list[RuleRun] = field(default_factory=list)


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def union(self, a: int, b: int) -> bool:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return False
        self.parent[max(ra, rb)] = min(ra, rb)
        return True


class CorrelationEngine:
    def __init__(
        self,
        sequence_rules: Sequence[DetectionRule] | None = None,
        disabled: Sequence[str] = (),
        params: GroupingParams | None = None,
    ) -> None:
        self.sequence_rules = (
            list(sequence_rules)
            if sequence_rules is not None
            else [rule_cls() for rule_cls in SEQUENCE_RULES]
        )
        self.disabled = list(disabled)
        self.params = params or GroupingParams()
        self._shared = self.params.shared_networks

    @classmethod
    def from_file(cls, path: Path | str | None = None) -> CorrelationEngine:
        return cls.from_dict(load_config_file(path))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CorrelationEngine:
        section = data.get("correlation") or {}
        if not isinstance(section, Mapping):
            raise ConfigurationError("'correlation' must be a mapping")
        extra = set(section) - {"window_minutes", "shared_ips", "sequences"}
        if extra:
            raise ConfigurationError(f"correlation: unknown key(s) {sorted(extra)}")
        try:
            params = GroupingParams(
                **{k: section[k] for k in ("window_minutes", "shared_ips") if k in section}
            )
        except PydanticValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(x) for x in first["loc"]) or "params"
            raise ConfigurationError(f"correlation.{where}: {first['msg']}") from None
        rules, disabled = build_rules(
            section.get("sequences"), SEQUENCE_RULES, section_name="correlation.sequences"
        )
        return cls(rules, disabled, params)

    # ---- public API ------------------------------------------------------------

    def run(self, events: Sequence[NormalizedEvent], alerts: Sequence[Alert]) -> CorrelationResult:
        """Run sequence rules on ``events``, then group ``alerts`` + sequence alerts."""
        sequences = run_rules(self.sequence_rules, self.disabled, events)
        incidents = self.group([*alerts, *sequences.alerts], events)
        return CorrelationResult(sequences.alerts, incidents, sequences.runs)

    def group(self, alerts: Sequence[Alert], events: Sequence[NormalizedEvent]) -> list[Incident]:
        if not alerts:
            return []
        by_id = {e.event_id: e for e in events}
        ordered = sorted(alerts, key=lambda a: (a.window_start, a.alert_id))
        uf = _UnionFind(len(ordered))
        links: list[tuple[int, int, CorrelationLink]] = []

        index: dict[EntityKey, list[int]] = defaultdict(list)
        for i, alert in enumerate(ordered):
            for key in self._entity_keys(alert, by_id):
                index[key].append(i)

        window = self.params.window
        for key in sorted(index):
            members = index[key]  # already in window_start order
            anchor = members[0]
            for i in members[1:]:
                gap = ordered[i].window_start - ordered[anchor].window_end
                if gap <= window and uf.union(anchor, i):
                    links.append((anchor, i, self._link(ordered[anchor], ordered[i], key, gap)))
                if ordered[i].window_end > ordered[anchor].window_end:
                    anchor = i

        groups: dict[int, list[int]] = defaultdict(list)
        for i in range(len(ordered)):
            groups[uf.find(i)].append(i)
        group_links: dict[int, list[CorrelationLink]] = defaultdict(list)
        for a, _b, link in links:
            group_links[uf.find(a)].append(link)

        incidents = [
            self._build_incident([ordered[i] for i in idxs], group_links[root], by_id)
            for root, idxs in groups.items()
        ]
        return sorted(incidents, key=lambda inc: (inc.first_seen, inc.incident_id))

    # ---- helpers ---------------------------------------------------------------

    def _is_shared(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self._shared)

    def _entity_keys(self, alert: Alert, by_id: Mapping[str, NormalizedEvent]) -> set[EntityKey]:
        keys: set[EntityKey] = {(alert.entity_type, alert.entity_value)}
        for event_id in alert.event_ids:
            event = by_id.get(event_id)
            if event is None:
                continue
            if event.source_ip:
                keys.add(("source_ip", event.source_ip))
            if event.username:
                keys.add(("username", event.username))
        # Shared infrastructure must not link unrelated activity.
        return {k for k in keys if not (k[0] == "source_ip" and self._is_shared(k[1]))}

    def _link(self, a: Alert, b: Alert, key: EntityKey, gap: timedelta) -> CorrelationLink:
        minutes = max(gap.total_seconds(), 0) / 60
        when = "overlapping in time" if minutes == 0 else f"{minutes:.0f} min apart"
        return CorrelationLink(
            alert_a=a.alert_id,
            alert_b=b.alert_id,
            entity_type=key[0],
            entity_value=key[1],
            gap_minutes=round(minutes, 1),
            explanation=(
                f"{a.rule_id} and {b.rule_id} both involve {key[0]}={key[1]}, {when} "
                f"(correlation window {self.params.window_minutes:g} min)."
            ),
        )

    def _build_incident(
        self,
        alerts: list[Alert],
        links: list[CorrelationLink],
        by_id: Mapping[str, NormalizedEvent],
    ) -> Incident:
        alerts = sorted(alerts, key=lambda a: (a.detected_at, a.alert_id))
        lead = sorted(alerts, key=lambda a: (-a.severity.rank, a.detected_at))[0]
        primary_type, primary_value = Counter(
            (a.entity_type, a.entity_value) for a in alerts
        ).most_common(1)[0][0]

        event_ids = list(dict.fromkeys(eid for a in alerts for eid in a.event_ids))
        known = [by_id[eid] for eid in event_ids if eid in by_id]
        known.sort(key=lambda e: (e.timestamp, e.event_id))
        event_ids = [e.event_id for e in known] + [eid for eid in event_ids if eid not in by_id]

        ips = {a.entity_value for a in alerts if a.entity_type == "source_ip"}
        ips |= {e.source_ip for e in known if e.source_ip}
        users = {a.entity_value for a in alerts if a.entity_type == "username"}
        users |= {e.username for e in known if e.username}

        rule_ids = sorted({a.rule_id for a in alerts})
        if len(alerts) == 1:
            summary = (
                "Single alert: no other alert shared an IP or account with it within "
                f"{self.params.window_minutes:g} minutes."
            )
        else:
            shared = sorted({f"{lk.entity_type}={lk.entity_value}" for lk in links})
            summary = (
                f"{len(alerts)} alerts from {len(rule_ids)} rule(s) grouped because they share "
                f"{', '.join(shared)} within {self.params.window_minutes:g} minutes. "
                "Multiple independent rules agreeing on the same entity strengthens the case "
                "for investigation; it does not by itself confirm malicious activity."
            )

        title = f"{lead.rule_name}: {primary_value}"
        if len(alerts) > 1:
            title += f" (+{len(alerts) - 1} correlated)"

        digest = hashlib.sha256("|".join(sorted(a.alert_id for a in alerts)).encode())
        return Incident(
            incident_id=f"inc_{digest.hexdigest()[:20]}",
            title=title,
            severity=lead.severity,
            first_seen=min(a.window_start for a in alerts),
            last_seen=max(a.window_end for a in alerts),
            primary_entity_type=primary_type,
            primary_entity_value=primary_value,
            source_ips=sorted(ips),
            usernames=sorted(users),
            alert_ids=[a.alert_id for a in alerts],
            rule_ids=rule_ids,
            event_ids=event_ids,
            links=links,
            timeline=[
                TimelineEntry(
                    timestamp=a.detected_at,
                    kind="alert",
                    ref_id=a.alert_id,
                    severity=a.severity,
                    summary=f"{a.rule_id} {a.rule_name}: {a.reason}",
                )
                for a in alerts
            ],
            summary=summary,
        )
