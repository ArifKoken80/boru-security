"""Correlation quality on the synthetic week: one incident per injected scenario."""

import json
from datetime import datetime, timedelta

import pytest

from boru.core.analysis import analyze_files
from boru.core.config import get_settings
from boru.core.pipeline import sample_inputs

EXPECTED_RULES = {
    "S1": ["BORU-AUTH-001"],
    "S2": ["BORU-AUTH-003"],
    "S3": ["BORU-AUTH-002", "BORU-CORR-001"],
    "S4": ["BORU-ADMIN-001", "BORU-AUTH-002"],
    "S5": ["BORU-FREQ-001", "BORU-RES-001", "SIGMA-79d954e9"],
    "S6": ["BORU-AUTH-002"],
    "S7": ["BORU-ACCESS-001"],
    "S8": ["BORU-AUTH-002", "BORU-CORR-002", "SIGMA-8a0985f3"],
    "S9": [
        "BORU-ADMIN-001",
        "BORU-AUTH-001",
        "BORU-CORR-002",
        "SIGMA-09b11652",  # correlation: SSH guessing, then sudo privilege change
        "SIGMA-25592143",  # correlation: SSH password guessing (event_count)
        "SIGMA-6fa0b384",
    ],
}


@pytest.fixture(scope="module")
def analysis():
    return analyze_files(sample_inputs(get_settings().samples_dir))


@pytest.fixture(scope="module")
def scenarios():
    path = get_settings().samples_dir / "scenarios.json"
    return json.loads(path.read_text(encoding="utf-8"))["scenarios"]


def _overlaps(incident, scenario, slack=timedelta(minutes=5)):
    start = datetime.fromisoformat(scenario["window_start"]) - slack
    end = datetime.fromisoformat(scenario["window_end"]) + slack
    return incident.first_seen <= end and incident.last_seen >= start


def test_no_rule_errors(analysis):
    assert analysis.rule_errors == []


def test_one_incident_per_scenario(analysis, scenarios):
    assert len(analysis.incidents) == len(scenarios)
    for s in scenarios:
        matching = [i for i in analysis.incidents if _overlaps(i, s)]
        assert len(matching) == 1, f"{s['id']}: {[i.title for i in matching]}"
        assert matching[0].rule_ids == EXPECTED_RULES[s["id"]], s["id"]


def test_deny_then_success_sequence_detected(analysis):
    (alert,) = [a for a in analysis.alerts if a.rule_id == "BORU-CORR-001"]
    assert alert.entity_value == "192.0.2.77"
    assert alert.evidence["usernames"] == ["deniz.kaya"]


def test_failures_then_success_only_for_injected_scenarios(analysis):
    # Baseline typos are one failure followed by success (threshold is 3), even though the
    # Windows log mirrors them; only the RDP (S8) and SSH (S9) scenarios may trigger CORR-002.
    alerts = {a.entity_value: a for a in analysis.alerts if a.rule_id == "BORU-CORR-002"}
    assert set(alerts) == {"selin.aydin", "deploy"}
    assert alerts["selin.aydin"].evidence["failure_count"] == 6
    assert alerts["deploy"].evidence["failure_count"] == 12


def test_full_compromise_chain_is_one_critical_incident(analysis):
    s9 = next(i for i in analysis.incidents if i.primary_entity_value == "deploy")
    assert len(s9.rule_ids) == 6  # three built-in rules, one Sigma rule, two Sigma correlations
    assert analysis.risk[s9.incident_id].priority == "critical"
    assert analysis.incidents[0] is s9  # first in the work queue


def test_every_alert_belongs_to_exactly_one_incident(analysis):
    grouped = [a for inc in analysis.incidents for a in inc.alert_ids]
    assert sorted(grouped) == sorted(a.alert_id for a in analysis.alerts)


def test_multi_alert_incidents_are_explained(analysis):
    for incident in analysis.incidents:
        assert len(incident.links) == incident.alert_count - 1
        for link in incident.links:
            assert link.entity_value in link.explanation


def test_jump_host_is_never_a_link(analysis):
    # config/rules.yaml lists the admin jump host as shared infrastructure.
    links = [link for inc in analysis.incidents for link in inc.links]
    assert all(link.entity_value != "10.20.5.9" for link in links)
    s4 = next(i for i in analysis.incidents if i.primary_entity_value == "admin.ops")
    assert [(lk.entity_type, lk.entity_value) for lk in s4.links] == [("username", "admin.ops")]
