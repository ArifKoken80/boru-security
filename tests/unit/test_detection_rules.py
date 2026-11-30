from datetime import timedelta

import pytest

from boru.detection.rules import (
    AccessDenialAnomaly,
    MultipleAccountFailuresFromSource,
    RepeatedAccessDifferentResources,
    RepeatedFailedAuthentication,
    SuspiciousEventFrequency,
    UnusualAdministrativeActivity,
    UnusualAuthenticationTime,
)
from boru.detection.windows import distinct, split_bursts, window_scan
from boru.models.event import EventType as T
from boru.models.event import Severity
from tests.factories import BASE, make_event, series


def run(rule, events):
    return rule.evaluate(sorted(events, key=lambda e: e.timestamp))


# ---- window helpers -------------------------------------------------------------


def test_split_bursts_by_gap():
    events = series(T.AUTH_LOGIN_FAILURE, 3, 60) + series(T.AUTH_LOGIN_FAILURE, 2, 60, seconds=3600)
    assert [len(b) for b in split_bursts(events, timedelta(minutes=5))] == [3, 2]


def test_window_scan_counts_and_first_crossing():
    events = series(T.AUTH_LOGIN_FAILURE, 10, 30)  # 10 events over 4.5 min
    scan = window_scan(events, timedelta(minutes=2), threshold=4)
    assert scan.max_value == 5  # 0,30,60,90,120 s fit in a 2-minute window
    assert scan.crossed_index == 3


def test_window_scan_distinct_measure():
    events = [make_event(T.AUTH_LOGIN_FAILURE, seconds=i, username=f"u{i % 3}") for i in range(9)]
    assert window_scan(events, timedelta(minutes=1), 3, distinct("username")).max_value == 3


# ---- AUTH-001 -------------------------------------------------------------------


def test_auth001_fires_at_threshold_with_evidence():
    failures = series(T.AUTH_LOGIN_FAILURE, 8, 30, username="bob", metadata={"reason": "bad pw"})
    lockout = make_event(T.AUTH_ACCOUNT_LOCKOUT, seconds=240, username="bob")
    (alert,) = run(RepeatedFailedAuthentication(), [*failures, lockout])
    assert alert.rule_id == "BORU-AUTH-001"
    assert alert.entity_value == "bob"
    assert alert.severity is Severity.HIGH
    assert alert.evidence["lockout_observed"] is True
    assert alert.evidence["failure_reasons"] == {"bad pw": 8}
    assert lockout.event_id in alert.event_ids
    assert alert.detected_at == failures[7].timestamp  # threshold reached at the 8th failure
    assert "8 failed logins" in alert.reason


def test_auth001_below_threshold_or_spread_out_is_silent():
    assert (
        run(RepeatedFailedAuthentication(), series(T.AUTH_LOGIN_FAILURE, 7, 30, username="bob"))
        == []
    )
    # 8 failures, but one every 20 minutes -> never 8 within 10 minutes
    assert (
        run(RepeatedFailedAuthentication(), series(T.AUTH_LOGIN_FAILURE, 8, 1200, username="bob"))
        == []
    )


def test_auth001_counts_per_account():
    events = [make_event(T.AUTH_LOGIN_FAILURE, seconds=i, username=f"u{i}") for i in range(20)]
    assert run(RepeatedFailedAuthentication(), events) == []


def test_auth001_separate_bursts_separate_alerts():
    a = series(T.AUTH_LOGIN_FAILURE, 8, 10, username="bob")
    b = series(T.AUTH_LOGIN_FAILURE, 8, 10, username="bob", seconds=7200)
    assert len(run(RepeatedFailedAuthentication(), a + b)) == 2


# ---- AUTH-002 -------------------------------------------------------------------


def _daily_logins(user, hour, days=6, **kw):
    return [
        make_event(
            T.AUTH_LOGIN_SUCCESS,
            at=BASE.replace(hour=hour) + timedelta(days=d),
            username=user,
            **kw,
        )
        for d in range(days)
    ]


def test_auth002_flags_login_far_from_baseline():
    odd = make_event(
        T.AUTH_LOGIN_SUCCESS, at=BASE.replace(hour=3) + timedelta(days=7), username="ece"
    )
    (alert,) = run(UnusualAuthenticationTime(), [*_daily_logins("ece", 9), odd])
    assert alert.event_ids == [odd.event_id]
    assert alert.evidence["distance_hours"] == 6.0
    assert alert.evidence["login_hour_utc"] == "03:00"


def test_auth002_regular_night_worker_not_flagged():
    # svc account logging in every night at 01:00 is its own baseline
    assert run(UnusualAuthenticationTime(), _daily_logins("svc", 1)) == []


def test_auth002_midnight_wraparound():
    events = [
        *_daily_logins("n", 23),
        make_event(T.AUTH_LOGIN_SUCCESS, at=BASE.replace(hour=1) + timedelta(days=9), username="n"),
    ]
    assert run(UnusualAuthenticationTime(), events) == []  # 23:00 -> 01:00 is 2 h, not 22 h


def test_auth002_requires_minimum_history():
    events = [
        *_daily_logins("new", 9, days=3),
        make_event(
            T.AUTH_LOGIN_SUCCESS, at=BASE.replace(hour=3) + timedelta(days=5), username="new"
        ),
    ]
    assert run(UnusualAuthenticationTime(), events) == []


# ---- AUTH-003 -------------------------------------------------------------------


def test_auth003_spray_across_accounts():
    events = [
        make_event(
            T.AUTH_LOGIN_FAILURE,
            seconds=60 * i,
            username=f"user{i}",
            source_ip="198.51.100.23",
            metadata={"reason": "unknown user" if i == 0 else "invalid password"},
        )
        for i in range(6)
    ]
    (alert,) = run(MultipleAccountFailuresFromSource(), events)
    assert alert.entity_type == "source_ip"
    assert alert.entity_value == "198.51.100.23"
    assert alert.evidence["distinct_accounts"] == 6
    assert alert.evidence["unknown_account_failures"] == 1
    assert "password spraying" in alert.reason


def test_auth003_many_failures_one_account_is_not_spray():
    events = series(T.AUTH_LOGIN_FAILURE, 30, 5, username="bob", source_ip="203.0.113.45")
    assert run(MultipleAccountFailuresFromSource(), events) == []


# ---- ACCESS-001 -----------------------------------------------------------------


def test_access001_attributes_to_user_when_known():
    events = series(T.WEB_REQUEST_FORBIDDEN, 10, 30, username="mert", resource="/admin")
    (alert,) = run(AccessDenialAnomaly(), events)
    assert (alert.entity_type, alert.entity_value) == ("username", "mert")
    assert alert.evidence["top_resources"] == {"/admin": 10}


def test_access001_falls_back_to_source_ip():
    events = series(T.WEB_REQUEST_FORBIDDEN, 10, 30, username=None, source_ip="203.0.113.9")
    (alert,) = run(AccessDenialAnomaly(), events)
    assert (alert.entity_type, alert.entity_value) == ("source_ip", "203.0.113.9")


def test_access001_ignores_not_found():
    assert run(AccessDenialAnomaly(), series(T.WEB_REQUEST_NOT_FOUND, 20, 10, username="x")) == []


# ---- ADMIN-001 ------------------------------------------------------------------


def test_admin001_routine_daytime_work_is_silent():
    events = [
        make_event(T.ADMIN_PASSWORD_RESET, minutes=5, username="admin.ops", target_username="a"),
        make_event(T.ADMIN_USER_MODIFIED, minutes=9, username="admin.ops", target_username="b"),
    ]
    assert run(UnusualAdministrativeActivity(), events) == []


def test_admin001_off_hours_only_is_medium():
    night = BASE.replace(hour=3)
    events = [
        make_event(T.ADMIN_PASSWORD_RESET, at=night, username="admin.ops", target_username="a")
    ]
    (alert,) = run(UnusualAdministrativeActivity(), events)
    assert alert.severity is Severity.MEDIUM
    assert alert.evidence["off_hours_actions"] == 1


def test_admin001_weekend_counts_as_off_hours():
    saturday = BASE + timedelta(days=4)  # Tuesday + 4 = Saturday, 10:00
    events = [make_event(T.ADMIN_PASSWORD_RESET, at=saturday, username="admin.ops")]
    assert len(run(UnusualAdministrativeActivity(), events)) == 1


def test_admin001_create_and_grant_at_night_is_high_and_includes_login():
    night = BASE.replace(hour=3, minute=40)
    login = make_event(T.AUTH_LOGIN_SUCCESS, at=night, username="admin.ops")
    events = [
        login,
        make_event(
            T.ADMIN_USER_CREATED,
            at=night,
            minutes=2,
            username="admin.ops",
            target_username="tmp.support",
        ),
        make_event(
            T.ADMIN_PRIVILEGE_CHANGE,
            at=night,
            minutes=3,
            username="admin.ops",
            target_username="tmp.support",
            metadata={"reason": "added to group: Domain Admins"},
        ),
    ]
    (alert,) = run(UnusualAdministrativeActivity(), events)
    assert alert.severity is Severity.HIGH
    assert alert.evidence["created_and_granted"] == ["tmp.support"]
    assert login.event_id in alert.event_ids


def test_admin001_sensitive_grant_in_business_hours_still_flagged():
    event = make_event(
        T.ADMIN_PRIVILEGE_CHANGE,
        username="admin.ops",
        target_username="x",
        metadata={"reason": "added to group: sudo"},
    )
    (alert,) = run(UnusualAdministrativeActivity(), [event])
    assert alert.severity is Severity.MEDIUM


def test_admin001_business_hours_respect_utc_offset():
    rule = UnusualAdministrativeActivity(UnusualAdministrativeActivity.Params(utc_offset_hours=3))
    late = BASE.replace(hour=17)  # 17:00 UTC = 20:00 local -> off hours
    assert len(run(rule, [make_event(T.ADMIN_PASSWORD_RESET, at=late, username="a")])) == 1


# ---- FREQ-001 -------------------------------------------------------------------


def test_freq001_high_volume_from_one_ip():
    events = series(T.WEB_REQUEST_SUCCESS, 40, 5, source_ip="10.20.1.50")
    (alert,) = run(SuspiciousEventFrequency(), events)
    assert alert.evidence["by_event_type"] == {"web.request.success": 40}


def test_freq001_same_volume_spread_out_is_silent():
    assert run(SuspiciousEventFrequency(), series(T.WEB_REQUEST_SUCCESS, 40, 60)) == []


# ---- RES-001 --------------------------------------------------------------------


def test_res001_enumeration_of_distinct_paths():
    events = [
        make_event(
            T.WEB_REQUEST_NOT_FOUND,
            seconds=3 * i,
            source_ip="203.0.113.99",
            resource=f"/p{i}",
            metadata={"http_status": 404, "user_agent": "scanner"},
        )
        for i in range(15)
    ]
    (alert,) = run(RepeatedAccessDifferentResources(), events)
    assert alert.evidence["distinct_resources"] == 15
    assert alert.evidence["status_counts"] == {"404": 15}


def test_res001_same_path_repeated_is_not_enumeration():
    events = series(T.WEB_REQUEST_NOT_FOUND, 50, 3, resource="/missing.png")
    assert run(RepeatedAccessDifferentResources(), events) == []


def test_res001_successful_requests_ignored():
    events = [make_event(T.WEB_REQUEST_SUCCESS, seconds=i, resource=f"/p{i}") for i in range(30)]
    assert run(RepeatedAccessDifferentResources(), events) == []


# ---- common properties ----------------------------------------------------------


@pytest.mark.parametrize(
    "rule_cls",
    [
        RepeatedFailedAuthentication,
        UnusualAuthenticationTime,
        MultipleAccountFailuresFromSource,
        AccessDenialAnomaly,
        UnusualAdministrativeActivity,
        SuspiciousEventFrequency,
        RepeatedAccessDifferentResources,
    ],
)
def test_every_rule_handles_empty_input_and_has_metadata(rule_cls):
    rule = rule_cls()
    assert rule.evaluate([]) == []
    assert rule.rule_id.startswith("BORU-")
    assert rule.recommended_actions
    assert rule.mitre_attack


def test_alert_id_is_deterministic():
    events = series(T.AUTH_LOGIN_FAILURE, 8, 10, username="bob")
    first = run(RepeatedFailedAuthentication(), events)[0]
    second = run(RepeatedFailedAuthentication(), list(reversed(events)))[0]
    assert first.alert_id == second.alert_id
