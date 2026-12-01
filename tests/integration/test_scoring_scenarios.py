"""Risk scoring on the synthetic week: sensible ordering, fully explained scores."""

import math

import pytest

from boru.core.analysis import analyze_files
from boru.core.config import PROJECT_ROOT, get_settings
from boru.core.pipeline import sample_inputs
from boru.detection.engine import load_config_file
from boru.scoring import RiskScorer


@pytest.fixture(scope="module")
def analysis():
    return analyze_files(sample_inputs(get_settings().samples_dir))


def _by_entity(analysis, value):
    (incident,) = [i for i in analysis.incidents if i.primary_entity_value == value]
    return analysis.risk[incident.incident_id]


def test_every_incident_scored(analysis):
    assert set(analysis.risk) == {i.incident_id for i in analysis.incidents}


def test_incidents_sorted_by_risk(analysis):
    scores = [analysis.risk[i.incident_id].score for i in analysis.incidents]
    assert scores == sorted(scores, reverse=True)


def test_scores_add_up(analysis):
    for score in analysis.risk.values():
        assert math.isclose(score.score, sum(f.points for f in score.factors), abs_tol=0.06)


def test_compromise_chain_ranks_first(analysis):
    top = analysis.incidents[0]
    # S9: brute force -> login -> privilege escalation, three rules agree
    assert set(top.rule_ids) == {"BORU-AUTH-001", "BORU-CORR-002", "BORU-ADMIN-001"}
    assert analysis.risk[top.incident_id].priority == "critical"


def test_relative_ordering_matches_analyst_intuition(analysis):
    s3 = _by_entity(analysis, "192.0.2.77")  # deny -> success, corroborated
    s2 = _by_entity(analysis, "198.51.100.23")  # spraying, 15 accounts
    s4 = _by_entity(analysis, "admin.ops")  # off-hours privileged change
    s1 = _by_entity(analysis, "svc.backup")  # brute force ended in lockout, no success
    s6 = _by_entity(analysis, "ece.demir")  # single unusual login
    s7 = _by_entity(analysis, "mert.aksoy")  # internal user, daytime 403s
    assert s3.score > s2.score > s1.score
    assert s4.score > s1.score
    assert max(s6.score, s7.score) < s1.score
    assert s6.priority != "critical" and s7.priority != "critical"


def test_shipped_scoring_config_valid():
    RiskScorer.from_dict(load_config_file(PROJECT_ROOT / "config" / "rules.yaml"))
