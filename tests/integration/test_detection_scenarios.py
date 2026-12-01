"""Detection quality against the synthetic ground truth (data/samples/scenarios.json).

Two properties are checked:
1. Recall:    every injected scenario produces the expected alert(s).
2. Precision: every alert belongs to some injected scenario (no false positives on
              the benign baseline: typos, nightly service logins, routine admin work).
"""

import json
from datetime import datetime, timedelta

import pytest

from boru.core.config import get_settings
from boru.core.pipeline import process_files, sample_inputs
from boru.detection import DetectionEngine

EXPECTED = {
    "S1": {"BORU-AUTH-001"},
    "S2": {"BORU-AUTH-003"},
    "S3": {"BORU-AUTH-002"},  # the deny->success sequence itself is a correlation (Phase 5)
    "S4": {"BORU-ADMIN-001", "BORU-AUTH-002"},
    "S5": {"BORU-RES-001", "BORU-FREQ-001"},
    "S6": {"BORU-AUTH-002"},
    "S7": {"BORU-ACCESS-001"},
    "S8": {"BORU-AUTH-002"},  # the failure->success sequence is a correlation rule
    "S9": {"BORU-AUTH-001", "BORU-ADMIN-001"},
}
SLACK = timedelta(minutes=5)


@pytest.fixture(scope="module")
def alerts():
    samples = get_settings().samples_dir
    events = process_files(sample_inputs(samples)).events
    return DetectionEngine.from_file().run(events).alerts


@pytest.fixture(scope="module")
def scenarios():
    path = get_settings().samples_dir / "scenarios.json"
    return json.loads(path.read_text(encoding="utf-8"))["scenarios"]


def _matches(alert, scenario) -> bool:
    start = datetime.fromisoformat(scenario["window_start"]) - SLACK
    end = datetime.fromisoformat(scenario["window_end"]) + SLACK
    if alert.window_end < start or alert.window_start > end:
        return False
    actors = {scenario.get("source_ip"), *scenario.get("users", [])}
    return alert.entity_value in actors


def test_every_scenario_detected(alerts, scenarios):
    for s in scenarios:
        fired = {a.rule_id for a in alerts if _matches(a, s)}
        assert EXPECTED[s["id"]] <= fired, f"{s['id']} {s['name']}: got {sorted(fired)}"


def test_no_false_positives_on_baseline(alerts, scenarios):
    unexplained = [a for a in alerts if not any(_matches(a, s) for s in scenarios)]
    assert unexplained == [], [(a.rule_id, a.entity_value, a.reason) for a in unexplained]


def test_alerts_are_explainable(alerts):
    for a in alerts:
        assert a.reason and a.evidence and a.recommended_actions and a.event_ids
        assert a.window_start <= a.detected_at <= a.window_end
