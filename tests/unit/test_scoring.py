import math

import pytest

from boru.core.exceptions import ConfigurationError
from boru.correlation import CorrelationEngine
from boru.models.event import EventType as T
from boru.models.event import Severity
from boru.models.risk import DISCLAIMER
from boru.scoring import DEFAULT_WEIGHTS, RiskScorer, ScoringConfig
from tests.factories import BASE, make_event
from tests.unit.test_correlation import _alert


def _score(alerts, events, scorer=None):
    scorer = scorer or RiskScorer()
    (incident,) = CorrelationEngine().group(alerts, events)
    return scorer.score_all([incident], alerts, events)[incident.incident_id]


def _factor(score, name):
    return next(f for f in score.factors if f.name == name)


def test_default_weights_sum_to_100():
    assert math.isclose(sum(DEFAULT_WEIGHTS.values()), 100)


def test_points_sum_to_score_and_are_explained():
    events = [make_event(T.AUTH_LOGIN_FAILURE, username="bob", source_ip="203.0.113.5")]
    score = _score([_alert("BORU-AUTH-001", events, severity=Severity.HIGH)], events)
    assert math.isclose(score.score, sum(f.points for f in score.factors), abs_tol=0.06)
    assert {f.name for f in score.factors} == set(DEFAULT_WEIGHTS)
    for f in score.factors:
        assert 0 <= f.normalized <= 1
        assert math.isclose(f.points, round(f.weight * f.normalized, 2), abs_tol=0.01)
        assert f.explanation
    assert score.disclaimer == DISCLAIMER
    assert "not a probability" in score.disclaimer


def test_minimal_internal_daytime_incident_scores_low():
    events = [make_event(T.WEB_REQUEST_FORBIDDEN, source_ip="10.20.1.10")]  # Tue 10:00
    score = _score([_alert("R", events, severity=Severity.LOW)], events)
    assert _factor(score, "external_source").points == 0
    assert _factor(score, "off_hours").points == 0
    assert _factor(score, "activity_volume").points == 0  # log10(1) = 0
    assert score.score == 7.5  # only severity: 0.25 * 30
    assert score.priority == "low"


@pytest.mark.parametrize(
    ("severity", "points"),
    [
        (Severity.INFO, 0),
        (Severity.LOW, 7.5),
        (Severity.MEDIUM, 15),
        (Severity.HIGH, 22.5),
        (Severity.CRITICAL, 30),
    ],
)
def test_severity_factor(severity, points):
    events = [make_event(T.WEB_REQUEST_FORBIDDEN)]
    assert (
        _factor(_score([_alert("R", events, severity=severity)], events), "severity").points
        == points
    )


def test_independent_signals_factor():
    events = [
        make_event(T.WEB_REQUEST_NOT_FOUND, source_ip="203.0.113.9", minutes=i) for i in range(3)
    ]
    alerts = [_alert(f"R{i}", [e]) for i, e in enumerate(events)]
    factor = _factor(_score(alerts, events), "independent_signals")
    assert factor.raw_value == 3
    assert factor.normalized == 1.0


def test_affected_accounts_factor_saturates():
    events = [
        make_event(T.AUTH_LOGIN_FAILURE, username=f"u{i}", source_ip="198.51.100.23", seconds=i)
        for i in range(12)
    ]
    factor = _factor(_score([_alert("R", events)], events), "affected_accounts")
    assert factor.raw_value == 12
    assert factor.normalized == 1.0


def test_sequence_and_privileged_factors():
    events = [
        make_event(T.ADMIN_USER_CREATED, username="admin", source_ip="10.20.5.9"),
        make_event(T.ADMIN_PRIVILEGE_CHANGE, username="admin", source_ip="10.20.5.9", minutes=1),
    ]
    score = _score([_alert("BORU-CORR-001", events, "username", "admin")], events)
    assert _factor(score, "sequence_evidence").raw_value == ["BORU-CORR-001"]
    assert _factor(score, "privileged_activity").points == 10


def test_off_hours_is_a_fraction():
    night = BASE.replace(hour=2)
    events = [make_event(T.WEB_REQUEST_FORBIDDEN, at=night), make_event(T.WEB_REQUEST_FORBIDDEN)]
    factor = _factor(_score([_alert("R", events)], events), "off_hours")
    assert factor.normalized == 0.5


def test_external_source_uses_configured_internal_networks():
    events = [make_event(T.WEB_REQUEST_FORBIDDEN, source_ip="192.168.1.5")]
    alerts = [_alert("R", events)]
    assert _factor(_score(alerts, events), "external_source").points == 0
    narrow = RiskScorer(ScoringConfig(internal_networks=("10.0.0.0/8",)))
    assert _factor(_score(alerts, events, narrow), "external_source").points == 5


def test_priority_thresholds():
    scorer = RiskScorer()
    assert [scorer._priority(s) for s in (0, 19.9, 20, 39.9, 40, 59.9, 60, 100)] == [
        "low",
        "low",
        "medium",
        "medium",
        "high",
        "high",
        "critical",
        "critical",
    ]


def test_custom_weights_change_score():
    events = [make_event(T.WEB_REQUEST_FORBIDDEN, source_ip="10.20.1.10")]
    weights = dict(DEFAULT_WEIGHTS, severity=60, independent_signals=0, affected_accounts=0)
    scorer = RiskScorer(ScoringConfig(weights=weights))
    assert _score([_alert("R", events, severity=Severity.LOW)], events, scorer).score == 15


@pytest.mark.parametrize(
    ("section", "message"),
    [
        ({"weights": dict(DEFAULT_WEIGHTS, severity=31)}, "sum to 100"),
        ({"weights": {"severity": 100}}, "missing"),
        ({"weights": dict(DEFAULT_WEIGHTS, severity=-5, off_hours=40)}, "non-negative"),
        ({"priority_thresholds": {"medium": 50, "high": 40, "critical": 60}}, "medium < high"),
        ({"internal_networks": ["10.0.0.0/33"]}, "internal_networks"),
        ({"business_start_hour": 20, "business_end_hour": 8}, "business_start_hour"),
        ({"unknown": 1}, "unknown"),
    ],
)
def test_invalid_scoring_config(section, message):
    with pytest.raises(ConfigurationError, match=message):
        RiskScorer.from_dict({"scoring": section})


def test_score_is_deterministic():
    events = [make_event(T.AUTH_LOGIN_FAILURE, username="bob", source_ip="203.0.113.5")]
    alerts = [_alert("R", events, severity=Severity.HIGH)]
    assert _score(alerts, events) == _score(alerts, events)


def test_sigma_temporal_correlation_counts_as_sequence_evidence():
    events = [make_event(T.AUTH_LOGIN_FAILURE, username="deploy", source_ip="198.51.100.200")]
    alert = _alert("SIGMA-12345678", events, "username", "deploy")
    temporal = alert.model_copy(update={"evidence": {"correlation_type": "temporal_ordered"}})
    counting = alert.model_copy(update={"evidence": {"correlation_type": "event_count"}})
    assert _factor(_score([temporal], events), "sequence_evidence").points == 10
    assert _factor(_score([counting], events), "sequence_evidence").points == 0
