"""End-to-end analysis: files -> events -> alerts -> incidents -> risk scores.

This is the single entry point used by the CLI, and later by storage and the dashboard.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from boru.core.pipeline import PipelineResult, process_files
from boru.correlation.engine import CorrelationEngine
from boru.detection.engine import DetectionEngine, RuleRun, load_config_file
from boru.ingestion.sources import SourceSpec
from boru.models.alert import Alert
from boru.models.incident import Incident
from boru.models.risk import RiskScore
from boru.scoring import RiskScorer


@dataclass
class AnalysisResult:
    pipeline: PipelineResult
    alerts: list[Alert] = field(default_factory=list)
    incidents: list[Incident] = field(default_factory=list)
    rule_runs: list[RuleRun] = field(default_factory=list)
    risk: dict[str, RiskScore] = field(default_factory=dict)  # incident_id -> score
    sigma_rules: list = field(default_factory=list)  # loaded Sigma rules (rule catalogue)
    sigma_skipped: list[tuple[str, str]] = field(default_factory=list)  # (file, reason)

    @property
    def rule_errors(self) -> list[RuleRun]:
        return [r for r in self.rule_runs if r.error]


def analyze_files(
    inputs: Iterable[tuple[Path | str, SourceSpec]], rules_file: Path | str | None = None
) -> AnalysisResult:
    config = load_config_file(rules_file)
    detection = DetectionEngine.from_dict(config)
    correlation = CorrelationEngine.from_dict(config)
    scorer = RiskScorer.from_dict(config)

    pipeline = process_files(inputs)
    detected = detection.run(pipeline.events)
    correlated = correlation.run(pipeline.events, detected.alerts)

    alerts = sorted(
        [*detected.alerts, *correlated.sequence_alerts],
        key=lambda a: (a.detected_at, a.rule_id, a.alert_id),
    )
    risk = scorer.score_all(correlated.incidents, alerts, pipeline.events)
    # Highest risk first: this is the order an analyst should work in.
    incidents = sorted(
        correlated.incidents,
        key=lambda i: (-risk[i.incident_id].score, i.first_seen, i.incident_id),
    )
    return AnalysisResult(
        pipeline=pipeline,
        alerts=alerts,
        incidents=incidents,
        rule_runs=[*detected.runs, *correlated.runs],
        risk=risk,
        sigma_rules=detection.sigma_rules,
        sigma_skipped=detection.sigma_skipped,
    )
