from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from boru.models.event import EventCategory, EventOutcome, EventType, NormalizedEvent, Severity
from boru.models.ingestion import IssueKind, RawRecord
from boru.normalization import MappingError, normalize, normalize_record
from boru.normalization.mappers import clean_str, clean_username, make_event_id, to_int

TS = datetime(2026, 11, 24, 9, 0, tzinfo=UTC)


def record(source: str, location: int = 1, **data) -> RawRecord:
    return RawRecord(
        source=source,
        source_file=f"{source}.test",
        location=location,
        timestamp=TS,
        data=data,
        fingerprint=f"fp-{source}-{sorted(data.items())}",
    )


def auth(**data):
    return record("auth", ts="x", src_ip="10.20.1.10", **data)


# ---- auth -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("action", "outcome", "expected", "event_outcome"),
    [
        ("login", "success", EventType.AUTH_LOGIN_SUCCESS, EventOutcome.SUCCESS),
        ("LOGIN", "Failure", EventType.AUTH_LOGIN_FAILURE, EventOutcome.FAILURE),
        ("logout", "success", EventType.AUTH_LOGOUT, EventOutcome.SUCCESS),
        ("account_lockout", None, EventType.AUTH_ACCOUNT_LOCKOUT, EventOutcome.UNKNOWN),
        ("user_created", "success", EventType.ADMIN_USER_CREATED, EventOutcome.SUCCESS),
        ("privilege_change", "success", EventType.ADMIN_PRIVILEGE_CHANGE, EventOutcome.SUCCESS),
        ("password_reset", "success", EventType.ADMIN_PASSWORD_RESET, EventOutcome.SUCCESS),
        ("login", None, EventType.UNKNOWN, EventOutcome.UNKNOWN),
    ],
)
def test_auth_action_mapping(action, outcome, expected, event_outcome):
    event = normalize_record(auth(action=action, outcome=outcome, user="Ayse.Yilmaz"))
    assert event.event_type is expected
    assert event.outcome is event_outcome
    assert event.username == "ayse.yilmaz"  # lowercased


def test_auth_fields_and_provenance():
    event = normalize_record(
        auth(
            action="privilege_change",
            outcome="success",
            user="admin.ops",
            target_user="tmp.support",
            host="srv-auth-01",
            detail="added to group",
        )
    )
    assert event.category is EventCategory.ADMINISTRATION
    assert event.severity is Severity.MEDIUM
    assert event.target_username == "tmp.support"
    assert event.hostname == event.resource == "srv-auth-01"
    assert event.metadata["reason"] == "added to group"
    assert "added to group" in event.description
    assert event.provenance.source_file == "auth.test"
    assert event.raw_event["user"] == "admin.ops"


def test_auth_unknown_action_is_kept_not_dropped():
    event = normalize_record(auth(action="mfa_challenge", outcome="success"))
    assert event.event_type is EventType.UNKNOWN
    assert event.metadata["unmapped_action"] == "mfa_challenge"


def test_auth_invalid_ip_raises():
    with pytest.raises(MappingError, match="src_ip"):
        normalize_record(record("auth", ts="x", action="login", src_ip="999.1.1.1"))


# ---- firewall -------------------------------------------------------------------


def fw(**overrides):
    data = {
        "timestamp": "x",
        "action": "DENY",
        "protocol": "tcp",
        "src_ip": "192.0.2.77",
        "src_port": "51000",
        "dst_ip": "10.20.0.10",
        "dst_port": "22",
        "rule_id": "R1",
    }
    data.update(overrides)
    return record("firewall", **data)


def test_firewall_deny():
    event = normalize_record(fw())
    assert event.event_type is EventType.NETWORK_CONNECTION_DENIED
    assert event.outcome is EventOutcome.FAILURE
    assert (event.source_port, event.destination_port) == (51000, 22)
    assert event.protocol == "TCP"
    assert event.resource == "10.20.0.10:22/TCP"
    assert event.metadata["rule_id"] == "R1"


@pytest.mark.parametrize("action", ["ALLOW", "accept", "Permit"])
def test_firewall_allow_synonyms(action):
    assert normalize_record(fw(action=action)).event_type is EventType.NETWORK_CONNECTION_ALLOWED


@pytest.mark.parametrize(
    ("field", "value"), [("dst_port", "abc"), ("dst_port", "70000"), ("dst_ip", "not-an-ip")]
)
def test_firewall_invalid_values(field, value):
    with pytest.raises(MappingError, match=field):
        normalize_record(fw(**{field: value}))


# ---- web ------------------------------------------------------------------------


def web(**overrides):
    data = {
        "time": "x",
        "client_ip": "10.20.1.10",
        "user": "-",
        "method": "get",
        "path": "/reports?q=1",
        "status": 200,
        "bytes": 512,
        "user_agent": "UA",
    }
    data.update(overrides)
    return record("web", **data)


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (200, EventType.WEB_REQUEST_SUCCESS),
        (302, EventType.WEB_REQUEST_SUCCESS),
        (401, EventType.WEB_REQUEST_FORBIDDEN),
        ("403", EventType.WEB_REQUEST_FORBIDDEN),
        (404, EventType.WEB_REQUEST_NOT_FOUND),
        (500, EventType.WEB_REQUEST_ERROR),
    ],
)
def test_web_status_mapping(status, expected):
    assert normalize_record(web(status=status)).event_type is expected


def test_web_fields():
    event = normalize_record(web(user="Mert.Aksoy"))
    assert event.username == "mert.aksoy"
    assert event.resource == "/reports"  # query string removed from resource
    assert event.metadata["url"] == "/reports?q=1"
    assert event.metadata["http_method"] == "GET"


def test_web_dash_user_becomes_none():
    assert normalize_record(web()).username is None


@pytest.mark.parametrize("status", [99, 600, "abc", True])
def test_web_invalid_status(status):
    with pytest.raises(MappingError, match="status"):
        normalize_record(web(status=status))


# ---- normalize() ----------------------------------------------------------------


def test_normalize_reports_invalid_records_as_issues():
    from boru.models.ingestion import IngestionResult

    result = IngestionResult(
        source="firewall",
        source_file="f.csv",
        location_unit="line",
        records=[fw(), fw(dst_port="bad", src_port="1")],
    )
    out = normalize(result)
    assert len(out.events) == 1
    assert out.issues[0].kind is IssueKind.INVALID_FIELD_VALUE
    assert "dst_port" in out.issues[0].message


# ---- model & helpers ------------------------------------------------------------


def test_event_id_is_deterministic_and_source_scoped():
    r = auth(action="login", outcome="success")
    assert make_event_id(r) == make_event_id(r)
    assert make_event_id(r) != make_event_id(r.model_copy(update={"source": "other"}))
    assert normalize_record(r).event_id.startswith("evt_")


def test_model_rejects_naive_timestamp_and_unknown_fields():
    base = normalize_record(auth(action="login", outcome="success")).model_dump()
    with pytest.raises(ValidationError):
        NormalizedEvent(**{**base, "timestamp": datetime(2026, 1, 1)})  # noqa: DTZ001
    base.pop("category")
    with pytest.raises(ValidationError):
        NormalizedEvent(**{**base, "unexpected": 1})


def test_model_converts_timestamp_to_utc():
    from datetime import timedelta, timezone

    base = normalize_record(auth(action="login", outcome="success")).model_dump()
    base.pop("category")
    local = datetime(2026, 11, 24, 12, 0, tzinfo=timezone(timedelta(hours=3)))
    assert NormalizedEvent(**{**base, "timestamp": local}).timestamp == TS


def test_severity_rank_order():
    assert Severity.INFO.rank < Severity.LOW.rank < Severity.MEDIUM.rank < Severity.CRITICAL.rank


@pytest.mark.parametrize(
    ("value", "expected"), [(" x ", "x"), ("-", None), ("", None), (None, None)]
)
def test_clean_str(value, expected):
    assert clean_str(value) == expected


def test_clean_username_and_to_int():
    assert clean_username(" Admin ") == "admin"
    assert to_int(" 443 ", "p", 0, 65535) == 443
    assert to_int("", "p", 0, 1) is None


def test_unregistered_source_is_a_configuration_error():
    from boru.core.exceptions import ConfigurationError

    with pytest.raises(ConfigurationError, match="no mapper registered"):
        normalize_record(record("syslog", msg="x"))


def test_model_validation_error_becomes_mapping_error(monkeypatch):
    # A mapper that produces a value the model rejects (port out of range) must surface as a
    # readable MappingError naming the field, not as a raw pydantic traceback.
    from boru.normalization import mappers
    from boru.normalization.mappers import build_event

    def bad_mapper(rec):
        return build_event(rec, EventType.WEB_REQUEST_SUCCESS, description="x", source_port=70000)

    monkeypatch.setitem(mappers.MAPPERS, "web", bad_mapper)
    with pytest.raises(MappingError, match="source_port"):
        normalize_record(web())
