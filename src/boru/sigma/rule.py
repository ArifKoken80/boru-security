"""Load Sigma rules and run them as BÖRÜ detection rules.

A loaded Sigma rule implements the ``DetectionRule`` interface, so its alerts flow
through correlation, scoring, storage, the dashboard and reports unchanged.

Alerting semantics:

- **Without aggregation:** matching events are grouped by entity (account if known,
  otherwise source IP) into bursts (default gap: 60 minutes). Each burst produces one
  alert, so one noisy rule does not flood the work queue.
- **With aggregation** (``| count() by Field > N`` and ``timeframe``): matching events
  are grouped by ``Field``. An alert fires for each burst where more than N events
  (or N distinct values for ``count(field)``) occur within the timeframe.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from boru.core.logging import get_logger
from boru.detection.base import DetectionRule
from boru.detection.windows import group_by, split_bursts, window_scan
from boru.models.alert import Alert
from boru.models.event import NormalizedEvent, Severity
from boru.sigma.condition import Aggregation, ConditionError, compile_condition
from boru.sigma.matcher import Document, MatchError, compile_selection, event_document

log = get_logger(__name__)

LEVELS = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}
_TIMEFRAME = re.compile(r"^\s*(\d+)\s*([smhd])\s*$")
_UNIT = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
DEFAULT_BURST_GAP = timedelta(minutes=60)


class SigmaRuleError(ValueError):
    """The rule cannot be used. The message says why; the rule is reported as skipped."""


@dataclass(frozen=True)
class SourceFilter:
    sources: frozenset[str]
    program: str | None = None  # for linux rules scoped to one service (sshd, sudo)

    def accepts(self, event: NormalizedEvent, doc: Document) -> bool:
        if event.source not in self.sources:
            return False
        return self.program is None or str(doc.get("program", "")).lower() == self.program


def map_logsource(logsource: dict[str, Any]) -> SourceFilter:
    """Map a Sigma logsource onto BÖRÜ sources. Raises SigmaRuleError if unsupported."""
    product = str(logsource.get("product", "")).lower()
    service = str(logsource.get("service", "")).lower()
    category = str(logsource.get("category", "")).lower()
    if product == "windows" and service in ("", "security"):
        return SourceFilter(frozenset({"windows"}))
    if product == "linux" and service in ("", "auth", "syslog"):
        return SourceFilter(frozenset({"syslog"}))
    if product == "linux" and service in ("sshd", "sudo"):
        return SourceFilter(frozenset({"syslog"}), program=service)
    if category == "firewall":
        return SourceFilter(frozenset({"firewall"}))
    if category in ("webserver", "proxy"):
        return SourceFilter(frozenset({"web"}))
    if product == "boru" and service in ("auth", "firewall", "web", "windows", "syslog"):
        return SourceFilter(frozenset({service}))
    raise SigmaRuleError(f"no BÖRÜ source for logsource {logsource}")


def _parse_timeframe(value: Any) -> timedelta:
    m = _TIMEFRAME.match(str(value))
    if m is None:
        raise SigmaRuleError(f"unsupported timeframe {value!r} (use e.g. 30s, 10m, 1h, 1d)")
    return timedelta(**{_UNIT[m.group(2)]: int(m.group(1))})


def _mitre(tags: Iterable[str]) -> tuple[str, ...]:
    out = []
    for tag in tags:
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", str(tag).lower())
        if m:
            out.append(m.group(1).upper())
    return tuple(out)


def _entity(event: NormalizedEvent) -> tuple[str, str] | None:
    if event.username:
        return "username", event.username
    if event.source_ip:
        return "source_ip", event.source_ip
    return None


def _entity_type_for(value: str) -> str:
    try:
        ipaddress.ip_address(value)
        return "source_ip"
    except ValueError:
        return "username"


@dataclass
class SigmaRule(DetectionRule):
    """One Sigma rule. Instance attributes play the role of the class attributes."""

    rule_id: str = ""
    name: str = ""
    description: str = ""
    default_severity: Severity = Severity.MEDIUM
    mitre_attack: tuple[str, ...] = ()
    recommended_actions: tuple[str, ...] = ()
    path: str = ""
    sigma_id: str = ""
    condition_text: str = ""
    source_filter: SourceFilter = field(default_factory=lambda: SourceFilter(frozenset()))
    selections: dict[str, Any] = field(default_factory=dict)
    evaluator: Any = None
    aggregation: Aggregation | None = None
    timeframe: timedelta | None = None
    kind: str = "sigma"
    reference_name: str = ""  # Sigma "name", used by correlation rules to refer to this rule

    def __post_init__(self) -> None:
        self.severity = self.default_severity
        self.params = None

    def _matches(self, event: NormalizedEvent) -> Document | None:
        doc = event_document(event)
        if not self.source_filter.accepts(event, doc):
            return None
        hits = {name: fn(doc) for name, fn in self.selections.items()}
        return doc if self.evaluator(hits) else None

    def evaluate(self, events: Sequence[NormalizedEvent]) -> list[Alert]:
        matched = [(e, doc) for e in events if (doc := self._matches(e)) is not None]
        if not matched:
            return []
        if self.aggregation is None:
            return self._alerts_per_burst([e for e, _ in matched])
        return self._aggregated(matched)

    def _alerts_per_burst(self, events: list[NormalizedEvent]) -> list[Alert]:
        alerts = []
        for (etype, value), group in group_by(events, _entity).items():
            for burst in split_bursts(group, DEFAULT_BURST_GAP):
                alerts.append(
                    self._alert(
                        burst,
                        burst[0],
                        etype,
                        value,
                        f"{len(burst)} event(s) matched Sigma rule '{self.name}' "
                        f"(condition: {self.condition_text}).",
                    )
                )
        return alerts

    def _aggregated(self, matched: list[tuple[NormalizedEvent, Document]]) -> list[Alert]:
        agg, window = self.aggregation, self.timeframe or timedelta(hours=1)
        assert agg is not None
        docs = {e.event_id: doc for e, doc in matched}
        events = [e for e, _ in matched]
        key = agg.by.lower() if agg.by else None
        groups = group_by(events, lambda e: str(docs[e.event_id].get(key)) if key else "*")
        alerts = []
        for group_value, group in groups.items():
            if key and group_value in ("None", ""):
                continue
            for burst in split_bursts(group, window):

                def measure(win, _docs=docs, _f=agg.field):
                    if _f is None:
                        return len(win)
                    return len({str(_docs[e.event_id].get(_f.lower())) for e in win})

                scan = window_scan(burst, window, agg.threshold, measure)
                if not scan.crossed:
                    continue
                if key:
                    etype, value = _entity_type_for(group_value), group_value
                else:
                    etype, value = _entity(burst[0]) or ("source_ip", "unknown")
                what = f"distinct {agg.field}" if agg.field else "events"
                reason = (
                    f"{scan.max_value} {what} within {window.total_seconds() / 60:g} min "
                    f"matched Sigma rule '{self.name}'"
                    + (f" for {agg.by}={group_value}" if key else "")
                    + f" (threshold {agg.threshold}; condition: {self.condition_text})."
                )
                alerts.append(self._alert(burst, burst[scan.crossed_index], etype, value, reason))
        return alerts

    def _alert(self, related, trigger, entity_type, entity_value, reason) -> Alert:
        return self.make_alert(
            related,
            detected_at_event=trigger,
            entity_type=entity_type,
            entity_value=entity_value,
            reason=reason,
            evidence={
                "sigma_id": self.sigma_id,
                "sigma_file": Path(self.path).name,
                "condition": self.condition_text,
                "matched_events": len(related),
                "sources": sorted(self.source_filter.sources),
            },
        )


def read_document(path: Path) -> dict[str, Any]:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise SigmaRuleError(f"cannot read: {exc}") from None
    if not isinstance(doc, dict):
        raise SigmaRuleError("not a Sigma rule (top level must be a mapping)")
    return doc


def rule_identity(doc: dict[str, Any]) -> tuple[str, str]:
    """(BÖRÜ rule ID, Sigma id) derived from the Sigma id, or the title if there is none."""
    title = str(doc.get("title") or "").strip()
    sigma_id = str(doc.get("id") or "")
    digest = hashlib.sha256((sigma_id or title).encode()).hexdigest()[:8]
    return f"SIGMA-{digest}", sigma_id


def common_metadata(doc: dict[str, Any]) -> dict[str, Any]:
    """Title, level, tags and false positives, shared by detection and correlation rules."""
    title = str(doc.get("title") or "").strip()
    if not title:
        raise SigmaRuleError("missing 'title'")
    level = str(doc.get("level", "medium")).lower()
    if level not in LEVELS:
        raise SigmaRuleError(f"unknown level '{level}'")
    false_positives = [str(x) for x in doc.get("falsepositives") or [] if x]
    actions = ["Review the matched events against the rule description."]
    if false_positives:
        actions.append("Known false positives: " + "; ".join(false_positives) + ".")
    rule_id, sigma_id = rule_identity(doc)
    return {
        "rule_id": rule_id,
        "sigma_id": sigma_id,
        "name": title[:255],
        "description": str(doc.get("description") or title).strip(),
        "default_severity": LEVELS[level],
        "mitre_attack": _mitre(doc.get("tags") or []),
        "recommended_actions": tuple(actions),
    }


def load_rule(path: Path) -> SigmaRule:
    """Parse one Sigma detection rule. Raises SigmaRuleError with a reason if unusable.

    Correlation rules reference other rules, so they are loaded with their folder by
    ``load_rules``.
    """
    doc = read_document(path)
    if "correlation" in doc:
        raise SigmaRuleError("correlation rule: load it together with the rules it references")
    return rule_from_document(doc, path)


def rule_from_document(doc: dict[str, Any], path: Path) -> SigmaRule:
    title = str(doc.get("title") or "").strip()
    detection = doc.get("detection")
    if not title or not isinstance(detection, dict):
        raise SigmaRuleError("missing 'title' or 'detection'")
    condition = detection.get("condition")
    if isinstance(condition, list):
        if len(condition) != 1:
            raise SigmaRuleError("multiple conditions are not supported")
        condition = condition[0]
    if "keywords" in detection:
        raise SigmaRuleError("keyword searches are not supported")
    names = [k for k in detection if k not in ("condition", "timeframe")]
    try:
        selections = {name: compile_selection(detection[name]) for name in names}
        evaluator, aggregation = compile_condition(condition, names)
    except (MatchError, ConditionError) as exc:
        raise SigmaRuleError(str(exc)) from None
    timeframe = _parse_timeframe(detection["timeframe"]) if "timeframe" in detection else None
    source_filter = map_logsource(doc.get("logsource") or {})
    return SigmaRule(
        **common_metadata(doc),
        path=str(path),
        condition_text=str(condition),
        source_filter=source_filter,
        selections=selections,
        evaluator=evaluator,
        aggregation=aggregation,
        timeframe=timeframe,
        reference_name=str(doc.get("name") or "").strip(),
    )


@dataclass
class SigmaLoadResult:
    rules: list[DetectionRule] = field(default_factory=list)  # rules that raise alerts
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (file, reason)
    reference_only: list[SigmaRule] = field(default_factory=list)  # used by correlations only


def _files(paths: Iterable[Path], result: SigmaLoadResult) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files.extend(sorted(x for x in p.rglob("*") if x.suffix.lower() in (".yml", ".yaml")))
        elif p.is_file():
            files.append(p)
        else:
            result.skipped.append((str(p), "path does not exist"))
    return files


def _skip(result: SigmaLoadResult, file: Path | str, reason: str) -> None:
    result.skipped.append((str(file), reason))
    log.warning("sigma rule skipped: %s: %s", Path(file).name, reason)


def load_rules(paths: Iterable[Path]) -> SigmaLoadResult:
    """Load every *.yml / *.yaml under ``paths``. Unusable rules are skipped with a reason.

    Two passes: detection rules first, then correlation rules, which are resolved against
    the detection rules by Sigma ``name`` or ``id`` (file order does not matter). A detection
    rule referenced only by correlations with ``generate: false`` raises no alerts of its own.
    """
    from boru.sigma.correlation import correlation_from_document

    result = SigmaLoadResult()
    documents: list[tuple[Path, dict[str, Any]]] = []
    for file in _files(paths, result):
        try:
            documents.append((file, read_document(file)))
        except SigmaRuleError as exc:
            _skip(result, file, str(exc))

    seen: dict[str, str] = {}
    base: list[SigmaRule] = []
    for file, doc in documents:
        if "correlation" in doc:
            continue
        try:
            rule = rule_from_document(doc, file)
        except SigmaRuleError as exc:
            _skip(result, file, str(exc))
            continue
        if rule.rule_id in seen:
            _skip(result, file, f"duplicate of {seen[rule.rule_id]}")
            continue
        seen[rule.rule_id] = file.name
        base.append(rule)

    lookup: dict[str, SigmaRule] = {}
    for rule in base:
        for key in (rule.reference_name, rule.sigma_id):
            if key:
                lookup[key] = rule

    correlations = []
    generating: set[str] = set()  # base rules some correlation asks to keep alerting
    referenced: set[str] = set()
    for file, doc in documents:
        if "correlation" not in doc:
            continue
        try:
            corr = correlation_from_document(doc, file, lookup)
        except SigmaRuleError as exc:
            _skip(result, file, str(exc))
            continue
        if corr.rule_id in seen:
            _skip(result, file, f"duplicate of {seen[corr.rule_id]}")
            continue
        seen[corr.rule_id] = file.name
        correlations.append(corr)
        for b in corr.bases:
            referenced.add(b.rule_id)
            if corr.generate:
                generating.add(b.rule_id)

    for rule in base:
        if rule.rule_id in referenced and rule.rule_id not in generating:
            result.reference_only.append(rule)
        else:
            result.rules.append(rule)
    result.rules.extend(correlations)
    return result
