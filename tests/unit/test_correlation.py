from datetime import timedelta

import pytest

from boru.core.exceptions import ConfigurationError
from boru.correlation import CorrelationEngine, DenyThenSuccess, FailuresThenSuccess, GroupingParams
from boru.detection.base import DetectionRule
from boru.models.event import EventType as T
from boru.models.event import Severity
from tests.factories import BASE, make_event, series

IP = "192.0.2.77"


def run(rule, events):
    return rule.evaluate(sorted(events, key=lambda e: e.timestamp))


# ---- BORU-CORR-001 deny -> success ---------------------------------------------------


def _denies(n=4, ip=IP, ports=(22, 3389, 445, 22)):
    return [
        make_event(T.NETWORK_CONNECTION_DENIED, seconds=30 * i, source_ip=ip).model_copy(
            update={"destination_port": ports[i % len(ports)]}
        )
        for i in range(n)
    ]


def test_deny_then_success_fires():
    login = make_event(T.AUTH_LOGIN_SUCCESS, minutes=10, source_ip=IP, username="deniz")
    (alert,) = run(DenyThenSuccess(), [*_denies(), login])
    assert alert.rule_id == "BORU-CORR-001"
    assert (alert.entity_type, alert.entity_value) == ("source_ip", IP)
    assert alert.detected_at == login.timestamp
    assert alert.evidence["denied_ports"] == {"22": 2, "445": 1, "3389": 1}
    assert alert.evidence["usernames"] == ["deniz"]
    assert login.event_id in alert.event_ids


@pytest.mark.parametrize(
    ("deny_count", "login_minutes", "login_ip"),
    [
        (2, 10, IP),  # too few denies
        (4, -5, IP),  # login happened before the denies
        (4, 120, IP),  # login outside the window
        (4, 10, "10.20.1.10"),  # login from a different IP
    ],
)
def test_deny_then_success_negative(deny_count, login_minutes, login_ip):
    login = make_event(
        T.AUTH_LOGIN_SUCCESS, minutes=login_minutes, source_ip=login_ip, username="d"
    )
    assert run(DenyThenSuccess(), [*_denies(deny_count), login]) == []


# ---- BORU-CORR-002 failures -> success -----------------------------------------------


def test_failures_then_success_from_new_ip():
    failures = series(T.AUTH_LOGIN_FAILURE, 3, 20, username="bob", source_ip="203.0.113.5")
    success = make_event(T.AUTH_LOGIN_SUCCESS, minutes=5, username="bob", source_ip="10.20.1.10")
    (alert,) = run(FailuresThenSuccess(), [*failures, success])
    assert alert.evidence["success_from_new_ip"] is True
    assert "different IP" in alert.reason


def test_failures_then_success_same_ip():
    failures = series(T.AUTH_LOGIN_FAILURE, 3, 20, username="bob")
    success = make_event(T.AUTH_LOGIN_SUCCESS, minutes=2, username="bob")
    (alert,) = run(FailuresThenSuccess(), [*failures, success])
    assert alert.evidence["success_from_new_ip"] is False


def test_single_typo_then_success_is_normal():
    failure = make_event(T.AUTH_LOGIN_FAILURE, username="bob")
    success = make_event(T.AUTH_LOGIN_SUCCESS, seconds=20, username="bob")
    assert run(FailuresThenSuccess(), [failure, success]) == []


def test_failures_without_success_is_not_this_rule():
    assert run(FailuresThenSuccess(), series(T.AUTH_LOGIN_FAILURE, 10, 5, username="bob")) == []


# ---- grouping ----------------------------------------------------------------------


class _Fixed(DetectionRule):
    """Test helper: emits one alert over the given events."""

    rule_id = "BORU-TEST"
    name = "fixed"
    description = "test"
    default_severity = Severity.LOW

    def __init__(self, rule_id, severity=Severity.LOW):
        super().__init__(severity=severity)
        self.rule_id = rule_id

    def evaluate(self, events):
        raise NotImplementedError

    def alert(self, events, entity_type, value):
        return self.make_alert(
            events,
            detected_at_event=events[0],
            entity_type=entity_type,
            entity_value=value,
            reason="r",
            evidence={},
        )


def _alert(rule_id, events, entity_type="source_ip", value=None, severity=Severity.LOW):
    value = value or events[0].source_ip
    return _Fixed(rule_id, severity).alert(events, entity_type, value)


def test_shared_ip_within_window_forms_one_incident():
    e1 = [make_event(T.WEB_REQUEST_NOT_FOUND, source_ip="203.0.113.99")]
    e2 = [make_event(T.WEB_REQUEST_NOT_FOUND, minutes=30, source_ip="203.0.113.99")]
    alerts = [_alert("R1", e1), _alert("R2", e2, severity=Severity.HIGH)]
    (incident,) = CorrelationEngine().group(alerts, e1 + e2)
    assert incident.alert_count == 2
    assert incident.severity is Severity.HIGH
    assert incident.rule_ids == ["R1", "R2"]
    (link,) = incident.links
    assert (link.entity_type, link.entity_value) == ("source_ip", "203.0.113.99")
    assert link.gap_minutes == 30
    assert "+1 correlated" in incident.title


def test_same_ip_far_apart_stays_separate():
    e1 = [make_event(T.WEB_REQUEST_NOT_FOUND, source_ip="203.0.113.99")]
    e2 = [make_event(T.WEB_REQUEST_NOT_FOUND, minutes=600, source_ip="203.0.113.99")]
    incidents = CorrelationEngine().group([_alert("R1", e1), _alert("R2", e2)], e1 + e2)
    assert len(incidents) == 2
    assert all(i.links == [] for i in incidents)
    assert "Single alert" in incidents[0].summary


def test_window_is_configurable():
    e1 = [make_event(T.WEB_REQUEST_NOT_FOUND, source_ip="203.0.113.99")]
    e2 = [make_event(T.WEB_REQUEST_NOT_FOUND, minutes=600, source_ip="203.0.113.99")]
    engine = CorrelationEngine(params=GroupingParams(window_minutes=720))
    assert len(engine.group([_alert("R1", e1), _alert("R2", e2)], e1 + e2)) == 1


def test_different_entities_not_grouped():
    e1 = [make_event(T.WEB_REQUEST_NOT_FOUND, source_ip="203.0.113.1")]
    e2 = [make_event(T.WEB_REQUEST_NOT_FOUND, source_ip="203.0.113.2")]
    assert len(CorrelationEngine().group([_alert("R1", e1), _alert("R2", e2)], e1 + e2)) == 2


def test_grouping_is_transitive_through_event_entities():
    # A: about IP X. B: about user U, but its event came from IP X. C: about user U.
    a_ev = [make_event(T.NETWORK_CONNECTION_DENIED, source_ip=IP)]
    b_ev = [make_event(T.AUTH_LOGIN_SUCCESS, minutes=5, source_ip=IP, username="deniz")]
    c_ev = [make_event(T.ADMIN_USER_CREATED, minutes=10, source_ip="10.20.5.9", username="deniz")]
    alerts = [
        _alert("A", a_ev),
        _alert("B", b_ev, "username", "deniz"),
        _alert("C", c_ev, "username", "deniz"),
    ]
    (incident,) = CorrelationEngine().group(alerts, a_ev + b_ev + c_ev)
    assert incident.alert_count == 3
    assert len(incident.links) == 2  # minimal explanation: a spanning tree
    assert incident.source_ips == ["10.20.5.9", IP]
    assert [t.ref_id for t in incident.timeline] == incident.alert_ids


def test_incident_id_is_deterministic():
    events = [make_event(T.WEB_REQUEST_NOT_FOUND, source_ip="203.0.113.9")]
    alerts = [_alert("R1", events)]
    assert (
        CorrelationEngine().group(alerts, events)[0].incident_id
        == CorrelationEngine().group(list(reversed(alerts)), events)[0].incident_id
    )


def test_group_empty():
    assert CorrelationEngine().group([], []) == []


def test_every_alert_in_exactly_one_incident():
    events = [
        make_event(T.WEB_REQUEST_NOT_FOUND, minutes=40 * i, source_ip="203.0.113.9")
        for i in range(5)
    ]
    alerts = [_alert(f"R{i}", [e]) for i, e in enumerate(events)]
    incidents = CorrelationEngine().group(alerts, events)
    ids = [a for inc in incidents for a in inc.alert_ids]
    assert sorted(ids) == sorted(a.alert_id for a in alerts)


# ---- config ------------------------------------------------------------------------


def test_config_parsing():
    engine = CorrelationEngine.from_dict(
        {"correlation": {"window_minutes": 30, "sequences": {"BORU-CORR-002": {"enabled": False}}}}
    )
    assert engine.params.window == timedelta(minutes=30)
    assert [r.rule_id for r in engine.sequence_rules] == ["BORU-CORR-001"]


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"correlation": {"window_minutes": 0}}, "window_minutes"),
        ({"correlation": {"windw": 5}}, "unknown key"),
        ({"correlation": {"sequences": {"BORU-CORR-999": {}}}}, "unknown rule"),
        (
            {"correlation": {"sequences": {"BORU-CORR-001": {"params": {"min_denies": 0}}}}},
            "min_denies",
        ),
        ({"correlation": "yes"}, "mapping"),
    ],
)
def test_invalid_config(config, message):
    with pytest.raises(ConfigurationError, match=message):
        CorrelationEngine.from_dict(config)


def test_base_timestamp_sanity():
    assert BASE.tzinfo is not None


# ---- shared infrastructure -------------------------------------------------------------


def _jump_host_alerts():
    # Two different admins, same jump host, ten minutes apart: unrelated activity.
    a_ev = [make_event(T.ADMIN_PASSWORD_RESET, source_ip="10.20.5.9", username="admin.a")]
    b_ev = [make_event(T.ADMIN_USER_CREATED, minutes=10, source_ip="10.20.5.9", username="admin.b")]
    alerts = [
        _alert("R1", a_ev, "username", "admin.a"),
        _alert("R2", b_ev, "username", "admin.b"),
    ]
    return alerts, a_ev + b_ev


def test_without_allow_list_shared_ip_over_links():
    alerts, events = _jump_host_alerts()
    (incident,) = CorrelationEngine().group(alerts, events)  # the known limitation
    assert incident.links[0].entity_value == "10.20.5.9"


def test_shared_ip_does_not_link_unrelated_admins():
    alerts, events = _jump_host_alerts()
    engine = CorrelationEngine(params=GroupingParams(shared_ips=("10.20.5.0/24",)))
    assert len(engine.group(alerts, events)) == 2


def test_shared_ip_still_links_through_other_entities():
    a_ev = [make_event(T.AUTH_LOGIN_SUCCESS, source_ip="10.20.5.9", username="admin.ops")]
    b_ev = [
        make_event(T.ADMIN_USER_CREATED, minutes=2, source_ip="10.20.5.9", username="admin.ops")
    ]
    alerts = [
        _alert("R1", a_ev, "username", "admin.ops"),
        _alert("R2", b_ev, "username", "admin.ops"),
    ]
    engine = CorrelationEngine(params=GroupingParams(shared_ips=("10.20.5.9/32",)))
    (incident,) = engine.group(alerts, a_ev + b_ev)
    assert incident.links[0].entity_type == "username"


def test_alert_about_a_shared_ip_is_still_reported():
    ev = [
        make_event(T.AUTH_LOGIN_FAILURE, source_ip="10.20.5.9", username=f"u{i}", seconds=i)
        for i in range(3)
    ]
    engine = CorrelationEngine(params=GroupingParams(shared_ips=("10.20.5.9/32",)))
    (incident,) = engine.group([_alert("R1", ev)], ev)
    assert incident.alert_count == 1


def test_shared_ips_from_config_and_validation():
    engine = CorrelationEngine.from_dict({"correlation": {"shared_ips": ["192.0.2.0/24"]}})
    assert engine.params.shared_ips == ("192.0.2.0/24",)
    with pytest.raises(ConfigurationError, match="shared_ips"):
        CorrelationEngine.from_dict({"correlation": {"shared_ips": ["not-a-network"]}})
