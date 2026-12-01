"""Detection engine: loads rule configuration and runs every enabled rule.

Configuration (``config/rules.yaml``)::

    rules:
      BORU-AUTH-001:
        enabled: true
        severity: high          # optional override
        params:
          threshold: 8
          window_minutes: 10

- Unknown rule IDs or unknown/invalid parameters raise ``ConfigurationError`` at
  load time (fail fast, never silently ignore a typo in a threshold).
- Rules not mentioned in the file run with their defaults.
- A rule that crashes during evaluation is reported and the other rules still run.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError as PydanticValidationError

from boru.core.config import get_settings
from boru.core.exceptions import ConfigurationError
from boru.core.logging import get_logger
from boru.detection.base import DetectionRule
from boru.detection.rules import ALL_RULES
from boru.models.alert import Alert
from boru.models.event import NormalizedEvent, Severity

log = get_logger(__name__)


@dataclass
class RuleRun:
    rule_id: str
    name: str
    enabled: bool
    alerts: int = 0
    duration_ms: float = 0.0
    error: str | None = None


@dataclass
class DetectionResult:
    alerts: list[Alert] = field(default_factory=list)
    runs: list[RuleRun] = field(default_factory=list)

    @property
    def errors(self) -> list[RuleRun]:
        return [r for r in self.runs if r.error]


class DetectionEngine:
    def __init__(
        self,
        rules: Sequence[DetectionRule],
        disabled: Sequence[str] = (),
        sigma_skipped: Sequence[tuple[str, str]] = (),
    ) -> None:
        self.rules = list(rules)
        self.disabled = list(disabled)
        self.sigma_skipped = list(sigma_skipped)  # (file, reason): reported, never silent

    @property
    def sigma_rules(self) -> list[DetectionRule]:
        return [r for r in self.rules if getattr(r, "kind", "") == "sigma"]

    @classmethod
    def default(cls) -> DetectionEngine:
        return cls([rule_cls() for rule_cls in ALL_RULES])

    @classmethod
    def from_file(cls, path: Path | str | None = None) -> DetectionEngine:
        return cls.from_dict(load_config_file(path))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DetectionEngine:
        if not isinstance(data, Mapping):
            raise ConfigurationError("rules config must be a mapping")
        rules, disabled = build_rules(data.get("rules"), ALL_RULES, section_name="rules")
        sigma, skipped = load_sigma_section(data.get("sigma"))
        clash = {r.rule_id for r in sigma} & {r.rule_id for r in rules}
        if clash:
            raise ConfigurationError(f"sigma rule IDs clash with built-in rules: {sorted(clash)}")
        return cls([*rules, *sigma], disabled, skipped)

    def run(self, events: Sequence[NormalizedEvent]) -> DetectionResult:
        return run_rules(self.rules, self.disabled, events)


def load_config_file(path: Path | str | None = None) -> dict[str, Any]:
    """Read the YAML rules file (default: settings.rules_file)."""
    path = Path(path) if path else get_settings().rules_file
    if not path.exists():
        raise ConfigurationError(f"rules file not found: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"{path.name}: invalid YAML: {exc}") from None
    if not isinstance(data, Mapping):
        raise ConfigurationError("rules config must be a mapping")
    return dict(data)


def load_sigma(section: Any):
    """Load the ``sigma:`` config section. Returns a SigmaLoadResult, or None if disabled.

    ``sigma: {enabled: true, paths: [rules/sigma]}``; paths are relative to the project.
    """
    from boru.core.config import PROJECT_ROOT
    from boru.sigma import load_rules

    if section is None:
        return None
    if not isinstance(section, Mapping):
        raise ConfigurationError("'sigma' must be a mapping")
    extra = set(section) - {"enabled", "paths"}
    if extra:
        raise ConfigurationError(f"sigma: unknown key(s) {sorted(extra)}")
    if not section.get("enabled", True):
        return None
    paths = section.get("paths") or []
    if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
        raise ConfigurationError("sigma.paths must be a list of directories or files")
    resolved = [Path(p) if Path(p).is_absolute() else PROJECT_ROOT / p for p in paths]
    result = load_rules(resolved)
    log.info(
        "sigma: %d alerting rule(s), %d building block(s), %d skipped",
        len(result.rules),
        len(result.reference_only),
        len(result.skipped),
    )
    return result


def load_sigma_section(section: Any) -> tuple[list[DetectionRule], list[tuple[str, str]]]:
    """Alerting Sigma rules and skipped files for the detection engine."""
    result = load_sigma(section)
    return ([], []) if result is None else (list(result.rules), result.skipped)


def build_rules(
    section: Any, rule_classes: Sequence[type[DetectionRule]], *, section_name: str
) -> tuple[list[DetectionRule], list[str]]:
    """Instantiate ``rule_classes`` from a ``{rule_id: {enabled, severity, params}}`` mapping.

    Shared by the detection engine and the correlation engine (sequence rules).
    """
    section = section or {}
    if not isinstance(section, Mapping):
        raise ConfigurationError(f"'{section_name}' must be a mapping of rule ID -> settings")
    known = {r.rule_id for r in rule_classes}
    unknown = sorted(set(section) - known)
    if unknown:
        raise ConfigurationError(f"unknown rule ID(s) in '{section_name}': {', '.join(unknown)}")

    rules: list[DetectionRule] = []
    disabled: list[str] = []
    for rule_cls in rule_classes:
        settings = section.get(rule_cls.rule_id) or {}
        if not isinstance(settings, Mapping):
            raise ConfigurationError(f"{rule_cls.rule_id}: settings must be a mapping")
        extra = set(settings) - {"enabled", "severity", "params"}
        if extra:
            raise ConfigurationError(f"{rule_cls.rule_id}: unknown key(s) {sorted(extra)}")
        if not settings.get("enabled", True):
            disabled.append(rule_cls.rule_id)
            continue
        try:
            params = rule_cls.Params(**(settings.get("params") or {}))
            severity = Severity(settings["severity"]) if "severity" in settings else None
        except PydanticValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(x) for x in first["loc"])
            raise ConfigurationError(f"{rule_cls.rule_id}: {where}: {first['msg']}") from None
        except ValueError:
            raise ConfigurationError(
                f"{rule_cls.rule_id}: invalid severity {settings['severity']!r}"
            ) from None
        rules.append(rule_cls(params, severity))
    return rules, disabled


def run_rules(
    rules: Sequence[DetectionRule], disabled: Sequence[str], events: Sequence[NormalizedEvent]
) -> DetectionResult:
    """Run each rule in isolation: one failing rule is reported, the rest still run."""
    ordered = sorted(events, key=lambda e: (e.timestamp, e.event_id))
    result = DetectionResult()
    for rule in rules:
        run = RuleRun(rule.rule_id, rule.name, enabled=True)
        started = time.perf_counter()
        try:
            alerts = rule.evaluate(ordered)
        except Exception as exc:  # isolate rule failures; report, don't crash
            run.error = f"{type(exc).__name__}: {exc}"
            log.exception("rule %s failed", rule.rule_id)
            alerts = []
        run.duration_ms = (time.perf_counter() - started) * 1000
        run.alerts = len(alerts)
        result.alerts.extend(alerts)
        result.runs.append(run)
    for rule_id in disabled:
        result.runs.append(RuleRun(rule_id, rule_id, enabled=False))
    result.alerts.sort(key=lambda a: (a.detected_at, a.rule_id, a.alert_id))
    return result
