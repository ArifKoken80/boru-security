"""Sigma support: conditions, field matching, rule loading and evaluation."""

import textwrap
from datetime import timedelta
from pathlib import Path

import pytest

from boru.core.config import PROJECT_ROOT
from boru.core.exceptions import ConfigurationError
from boru.detection import DetectionEngine
from boru.models.event import EventType as T
from boru.models.event import Severity
from boru.sigma import SigmaRuleError, load_rule, load_rules
from boru.sigma.condition import ConditionError, compile_condition
from boru.sigma.matcher import MatchError, compile_field, compile_selection, event_document
from tests.factories import make_event

# ---- conditions ---------------------------------------------------------------------------


def _eval(condition, names, **hits):
    evaluator, _ = compile_condition(condition, names)
    return evaluator({n: hits.get(n, False) for n in names})


@pytest.mark.parametrize(
    ("condition", "hits", "expected"),
    [
        ("a", {"a": True}, True),
        ("a and b", {"a": True}, False),
        ("a or b", {"b": True}, True),
        ("not a", {}, True),
        ("a and not b", {"a": True, "b": True}, False),
        ("a or b and c", {"a": True}, True),  # and binds tighter than or
        ("(a or b) and c", {"a": True}, False),
        ("1 of sel*", {"sel_x": True}, True),
        ("all of sel*", {"sel_x": True}, False),
        ("all of sel*", {"sel_x": True, "sel_y": True}, True),
        ("1 of them", {"a": True}, True),
        (
            "all of them",
            {"a": True, "b": True, "c": True, "sel_x": True, "sel_y": True, "A": True, "B": True},
            True,
        ),
        ("A AND NOT B", {"A": True}, True),  # keywords are case-insensitive
    ],
)
def test_condition_semantics(condition, hits, expected):
    names = ["a", "b", "c", "sel_x", "sel_y", "A", "B", "_private"]
    assert _eval(condition, names, **hits) is expected


def test_them_excludes_underscore_selections():
    assert _eval("all of them", ["a", "_helper"], a=True) is True


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        ("missing", "unknown selection"),
        ("a and", "ended unexpectedly"),
        ("(a", "ended unexpectedly"),
        ("a b", "unexpected token"),
        ("1 of nothing*", "matches no selection"),
        ("a | near b", "unsupported aggregation"),
        ("a | count() > 1 | count() > 2", "only one aggregation"),
        ("a $ b", "unexpected text"),
        ("", "non-empty"),
    ],
)
def test_condition_errors(condition, message):
    with pytest.raises(ConditionError, match=message):
        compile_condition(condition, ["a", "b"])


def test_aggregation_parsing():
    _, agg = compile_condition("a | count() by IpAddress > 5", ["a"])
    assert (agg.field, agg.by, agg.threshold) == (None, "IpAddress", 6)
    _, agg = compile_condition("a | count(TargetUserName) by IpAddress >= 3", ["a"])
    assert (agg.field, agg.by, agg.threshold) == ("TargetUserName", "IpAddress", 3)


# ---- field matching -----------------------------------------------------------------------


def doc(**fields):
    return {k.lower(): v for k, v in fields.items()}


@pytest.mark.parametrize(
    ("spec", "value", "actual", "expected"),
    [
        ("f", "Admin", "admin", True),  # case-insensitive equality
        ("f", "adm*", "administrator", True),
        ("f", "ad?in", "admin", True),
        ("f", "admin", "administrator", False),  # equality, not substring
        ("f", r"a\*b", "a*b", True),  # escaped wildcard
        ("f", r"a\*b", "axxb", False),
        ("f|contains", "/.env", "/app/.env.bak", True),
        ("f|startswith", "/admin", "/administrator/", True),
        ("f|endswith", ".sql", "/db.sql", True),
        ("f|endswith", ".sql", "/db.sql.gz", False),
        ("f", ["a", "b"], "b", True),  # list = OR
        ("f|contains|all", ["usermod", "sudo"], "usermod -aG sudo x", True),
        ("f|contains|all", ["usermod", "wheel"], "usermod -aG sudo x", False),
        ("f|re", r"-a?G\s+sudo", "usermod -aG sudo x", True),
        ("f|cidr", "10.20.0.0/16", "10.20.1.10", True),
        ("f|cidr", "10.20.0.0/16", "192.0.2.1", False),
        ("f|cidr", "10.20.0.0/16", "not-an-ip", False),
        ("f|gt", 4, 5, True),
        ("f|lte", 4, "4", True),
        ("f|gt", 4, "x", False),
        ("f", 4625, 4625, True),  # numbers compare as strings
        ("f", None, None, True),  # null: field absent
        ("f", None, "x", False),
        ("missing", "x", None, False),
        # value-transforming modifiers
        ("f|cased", "Admin", "Admin", True),
        ("f|cased", "Admin", "admin", False),
        ("f|base64|contains", "/etc/passwd", "x L2V0Yy9wYXNzd2Q= y", True),
        ("f|base64", "/etc/passwd", "l2v0yy9wyxnzd2q=", False),  # base64 is case-sensitive
        ("f|base64offset|contains", "http://", "aHR0cDovL3p6", True),
        ("f|base64offset|contains", "http://", "eGh0dHA6Ly96eg==", True),
        ("f|base64offset|contains", "http://", "eHlodHRwOi8veno=", True),
        ("f|base64offset|contains", "http://", "c29tZXRoaW5nIGVsc2U=", False),
        ("f|windash|contains", "-enc", "powershell /enc AAA", True),
        ("f|windash|contains", "-enc", "powershell " + chr(0x2013) + "enc AAA", True),
        ("f|windash|contains", "-enc", "powershell +enc AAA", False),
        ("f|exists", True, "x", True),
        ("f|exists", True, None, False),
        ("f|exists", False, None, True),
    ],
)
def test_field_matching(spec, value, actual, expected):
    assert compile_field(spec, value)(doc(f=actual)) is expected


@pytest.mark.parametrize(
    ("spec", "value", "message"),
    [
        ("f|utf16le", "x", "unsupported modifier"),
        ("f|re", "(", "invalid regular expression"),
        ("f|cidr", "10.0.0.0/99", "invalid CIDR"),
        ("f|gt", "many", "needs a number"),
        ("f", [], "empty value list"),
        ("f|exists", "yes", "takes true or false"),
        ("f|exists|contains", True, "takes true or false"),
        ("f|base64offset", "x", "requires 'contains'"),
        ("f|windash|contains|all", ["-a", "-b"], "'all' cannot be combined"),
    ],
)
def test_field_errors(spec, value, message):
    with pytest.raises(MatchError, match=message):
        compile_field(spec, value)


def test_selection_map_and_list():
    selection = compile_selection({"a": 1, "b|contains": "x"})
    assert selection(doc(a=1, b="xyz"))
    assert not selection(doc(a=1, b="yz"))
    either = compile_selection([{"a": 1}, {"b": 2}])
    assert either(doc(b=2))
    with pytest.raises(MatchError, match="keyword lists"):
        compile_selection(["plain", "keywords"])


def test_event_document_layers():
    event = make_event(
        T.AUTH_LOGIN_FAILURE,
        username="selin.aydin",
        source_ip="203.0.113.77",
        metadata={"logon_type": "remote_interactive"},
        source="windows",
    )
    event = event.model_copy(
        update={
            "raw_event": {
                "EventID": 4625,
                "EventData": {"IpAddress": "203.0.113.77", "LogonType": 10},
            }
        }
    )
    d = event_document(event)
    assert d["username"] == "selin.aydin"  # normalized
    assert d["logon_type"] == "remote_interactive"  # metadata
    assert d["eventid"] == 4625  # raw, top level
    assert d["logontype"] == 10 and d["eventdata.logontype"] == 10  # raw, nested and flat
    assert d["event_type"] == "auth.login.failure"


def test_web_field_aliases():
    event = make_event(T.WEB_REQUEST_NOT_FOUND, source="web").model_copy(
        update={"raw_event": {"path": "/.env", "status": 404, "client_ip": "203.0.113.99"}}
    )
    d = event_document(event)
    assert (d["cs-uri-stem"], d["sc-status"], d["c-ip"]) == ("/.env", 404, "203.0.113.99")


# ---- rule loading -------------------------------------------------------------------------


def write(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return path


BASE = """
title: Test rule
id: 11111111-2222-3333-4444-555555555555
level: high
tags: [attack.credential_access, attack.t1110.001, attack.t1021]
logsource: {product: windows, service: security}
falsepositives: [Admins testing]
"""


def test_load_rule_metadata(tmp_path):
    rule = load_rule(
        write(
            tmp_path,
            "r.yml",
            BASE + "detection:\n  selection: {EventID: 4625}\n  condition: selection\n",
        )
    )
    assert rule.rule_id.startswith("SIGMA-") and len(rule.rule_id) == 14
    assert rule.default_severity is Severity.HIGH
    assert rule.mitre_attack == ("T1110.001", "T1021")
    assert rule.source_filter.sources == {"windows"}
    assert any("Admins testing" in a for a in rule.recommended_actions)
    assert rule.kind == "sigma"


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("- just a list\n", "top level must be a mapping"),
        ("title: x\n", "missing 'title' or 'detection'"),
        (BASE + "detection:\n  keywords: [evil]\n  condition: keywords\n", "keyword"),
        (BASE + "detection:\n  s: {f|expand: x}\n  condition: s\n", "unsupported modifier"),
        (BASE + "detection:\n  s: {f: x}\n  condition: s\n  timeframe: 1w\n", "timeframe"),
        (
            BASE.replace("level: high", "level: severe")
            + "detection:\n  s: {f: x}\n  condition: s\n",
            "unknown level",
        ),
        (
            BASE.replace("product: windows, service: security", "product: macos")
            + "detection:\n  s: {f: x}\n  condition: s\n",
            "no BÖRÜ source",
        ),
        ("title: [unclosed\n", "cannot read"),
        (BASE + "detection:\n  s: {f: x}\n  condition: [s, s]\n", "multiple conditions"),
    ],
)
def test_unusable_rules_are_skipped_with_a_reason(tmp_path, body, reason):
    path = write(tmp_path, "bad.yml", body)
    with pytest.raises(SigmaRuleError, match=reason):
        load_rule(path)
    result = load_rules([tmp_path])
    assert result.rules == []
    assert len(result.skipped) == 1 and reason.split()[0].lower() in result.skipped[0][1].lower()


def test_load_rules_directory_duplicates_and_missing_paths(tmp_path):
    body = BASE + "detection:\n  s: {EventID: 1}\n  condition: s\n"
    write(tmp_path, "a.yml", body)
    write(tmp_path, "b.yaml", body)  # same id
    write(tmp_path, "notes.txt", "ignored")
    result = load_rules([tmp_path, tmp_path / "nope"])
    assert len(result.rules) == 1
    reasons = [r for _, r in result.skipped]
    assert any("duplicate" in r for r in reasons) and any("does not exist" in r for r in reasons)


@pytest.mark.parametrize(
    ("logsource", "sources"),
    [
        ({"product": "windows"}, {"windows"}),
        ({"product": "linux", "service": "sshd"}, {"syslog"}),
        ({"category": "firewall"}, {"firewall"}),
        ({"category": "webserver"}, {"web"}),
        ({"product": "boru", "service": "auth"}, {"auth"}),
    ],
)
def test_logsource_mapping(logsource, sources):
    from boru.sigma.rule import map_logsource

    assert map_logsource(logsource).sources == sources


# ---- evaluation ---------------------------------------------------------------------------


def _rule(tmp_path, detection: str, logsource="{product: boru, service: auth}"):
    header = (
        "title: T\n"
        "id: 99999999-0000-0000-0000-000000000000\n"
        "level: medium\n"
        f"logsource: {logsource}\n"
        "detection:\n"
    )
    body = textwrap.indent(textwrap.dedent(detection).strip() + "\n", "  ")
    return load_rule(write(tmp_path, "r.yml", header + body))


def _auth_failure(seconds, user="bob", ip="198.51.100.9"):
    return make_event(
        T.AUTH_LOGIN_FAILURE, seconds=seconds, username=user, source_ip=ip, source="auth"
    )


def test_plain_rule_one_alert_per_entity_burst(tmp_path):
    rule = _rule(
        tmp_path,
        """
        selection: {event_type: auth.login.failure}
        condition: selection
    """,
    )
    events = [_auth_failure(i) for i in range(3)] + [_auth_failure(4 * 3600)]
    alerts = rule.evaluate(events)
    assert [len(a.event_ids) for a in alerts] == [3, 1]  # two bursts, 4 h apart
    assert alerts[0].entity_value == "bob"
    assert alerts[0].evidence["sigma_id"].startswith("99999999")


def test_source_filter_applies(tmp_path):
    rule = _rule(
        tmp_path,
        """
        selection: {event_type: auth.login.failure}
        condition: selection
    """,
        logsource="{product: windows}",
    )
    assert rule.evaluate([_auth_failure(0)]) == []  # event is from "auth", rule is for Windows


def test_aggregation_count_by(tmp_path):
    rule = _rule(
        tmp_path,
        """
        selection: {event_type: auth.login.failure}
        timeframe: 5m
        condition: selection | count() by source_ip > 3
    """,
    )
    assert rule.evaluate([_auth_failure(i * 10) for i in range(3)]) == []
    (alert,) = rule.evaluate([_auth_failure(i * 10) for i in range(4)])
    assert (alert.entity_type, alert.entity_value) == ("source_ip", "198.51.100.9")
    spread = [_auth_failure(i * 400) for i in range(10)]  # 400 s apart: never 4 within 5 min
    assert rule.evaluate(spread) == []


def test_aggregation_counts_distinct_values(tmp_path):
    rule = _rule(
        tmp_path,
        """
        selection: {event_type: auth.login.failure}
        timeframe: 30m
        condition: selection | count(username) by source_ip >= 3
    """,
    )
    same_user = [_auth_failure(i, user="bob") for i in range(10)]
    assert rule.evaluate(same_user) == []
    spray = [_auth_failure(i, user=f"u{i}") for i in range(3)]
    (alert,) = rule.evaluate(spray)
    assert "3 distinct username" in alert.reason


def test_shipped_rules_load_without_skips():
    result = load_rules([PROJECT_ROOT / "rules" / "sigma"])
    assert len(result.rules) == 5 and len(result.reference_only) == 2 and result.skipped == []


# ---- correlation rules ----------------------------------------------------------------------

BASE_FAIL = """
title: Auth failure
name: auth_failure
id: aaaaaaaa-0000-0000-0000-000000000001
level: low
logsource: {product: boru, service: auth}
detection:
  selection: {event_type: auth.login.failure}
  condition: selection
"""
BASE_SUCCESS = """
title: Auth success
name: auth_success
id: aaaaaaaa-0000-0000-0000-000000000002
level: low
logsource: {product: boru, service: auth}
detection:
  selection: {event_type: auth.login.success}
  condition: selection
"""


def _corr(tmp_path, body: str, generate: bool = False):
    (tmp_path / "fail.yml").write_text(BASE_FAIL, encoding="utf-8")
    (tmp_path / "ok.yml").write_text(BASE_SUCCESS, encoding="utf-8")
    header = "title: C\nid: cccccccc-0000-0000-0000-000000000001\nlevel: high\ncorrelation:\n"
    gen = f"  generate: {'true' if generate else 'false'}\n"
    (tmp_path / "corr.yml").write_text(
        header + textwrap.indent(textwrap.dedent(body), "  ") + gen, encoding="utf-8"
    )
    return load_rules([tmp_path])


def _corr_rule(result):
    return next(r for r in result.rules if getattr(r, "corr_type", None))


def _ok(seconds, user="bob", ip="198.51.100.9"):
    return make_event(
        T.AUTH_LOGIN_SUCCESS, seconds=seconds, username=user, source_ip=ip, source="auth"
    )


def test_event_count_and_generate_false(tmp_path):
    result = _corr(
        tmp_path,
        """
        type: event_count
        rules: [auth_failure]
        group-by: [source_ip]
        timespan: 5m
        condition: {gte: 4}
    """,
    )
    assert [r.reference_name for r in result.reference_only] == ["auth_failure"]
    rule = _corr_rule(result)
    assert rule.evaluate([_auth_failure(i * 10) for i in range(3)]) == []
    (alert,) = rule.evaluate([_auth_failure(i * 10) for i in range(4)])
    assert (alert.entity_type, alert.entity_value) == ("source_ip", "198.51.100.9")
    assert alert.evidence["correlation_type"] == "event_count"
    assert alert.evidence["observed"] == 4


def test_generate_true_keeps_base_rules_alerting(tmp_path):
    result = _corr(
        tmp_path,
        """
        type: event_count
        rules: [auth_failure]
        timespan: 5m
        condition: {gt: 1}
    """,
        generate=True,
    )
    assert result.reference_only == []
    assert {r.name for r in result.rules} >= {"Auth failure", "Auth success", "C"}


def test_value_count_distinct_accounts(tmp_path):
    rule = _corr_rule(
        _corr(
            tmp_path,
            """
        type: value_count
        rules: [auth_failure]
        group-by: [source_ip]
        timespan: 30m
        condition: {field: username, gte: 3}
    """,
        )
    )
    assert rule.evaluate([_auth_failure(i, user="bob") for i in range(10)]) == []
    (alert,) = rule.evaluate([_auth_failure(i, user=f"u{i}") for i in range(3)])
    assert "3 distinct username" in alert.reason


def test_temporal_any_order(tmp_path):
    rule = _corr_rule(
        _corr(
            tmp_path,
            """
        type: temporal
        rules: [auth_failure, auth_success]
        group-by: [username]
        timespan: 10m
    """,
        )
    )
    assert len(rule.evaluate([_ok(0), _auth_failure(60)])) == 1  # success first is fine
    assert rule.evaluate([_auth_failure(0), _ok(3600)]) == []  # too far apart


def test_temporal_ordered_requires_order(tmp_path):
    rule = _corr_rule(
        _corr(
            tmp_path,
            """
        type: temporal_ordered
        rules: [auth_failure, auth_success]
        group-by: [username]
        timespan: 10m
    """,
        )
    )
    assert rule.evaluate([_ok(0), _auth_failure(60)]) == []  # wrong order
    (alert,) = rule.evaluate([_auth_failure(0), _auth_failure(30), _ok(90)])
    assert alert.entity_value == "bob"
    assert len(alert.event_ids) == 3
    assert rule.evaluate([_auth_failure(0, user="a"), _ok(30, user="b")]) == []  # other group


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("type: near\nrules: [auth_failure]\ntimespan: 5m\n", "unsupported correlation type"),
        ("type: event_count\nrules: [nope]\ntimespan: 5m\ncondition: {gte: 2}\n", "not found"),
        ("type: event_count\nrules: []\ntimespan: 5m\ncondition: {gte: 2}\n", "non-empty"),
        ("type: event_count\nrules: [auth_failure]\ncondition: {gte: 2}\n", "timespan"),
        (
            "type: event_count\nrules: [auth_failure]\ntimespan: 5m\ncondition: {lt: 2}\n",
            "gt' or 'gte",
        ),
        (
            "type: event_count\nrules: [auth_failure]\ntimespan: 5m\ncondition: {gte: many}\n",
            "integer",
        ),
        (
            "type: value_count\nrules: [auth_failure]\ntimespan: 5m\ncondition: {gte: 2}\n",
            "condition.field",
        ),
        ("type: temporal\nrules: [auth_failure]\ntimespan: 5m\n", "at least two"),
        (
            "type: temporal\nrules: [auth_failure, auth_success]\ntimespan: 5m\n"
            "aliases: {ip: {auth_failure: source_ip}}\n",
            "aliases",
        ),
    ],
)
def test_unusable_correlations_are_skipped(tmp_path, body, reason):
    result = _corr(tmp_path, body)
    assert not any(getattr(r, "corr_type", None) for r in result.rules)
    assert any(reason in why for _, why in result.skipped), result.skipped


def test_load_rule_redirects_correlations(tmp_path):
    path = write(tmp_path, "c.yml", "title: C\ncorrelation: {type: event_count}\n")
    with pytest.raises(SigmaRuleError, match="load it together"):
        load_rule(path)


# ---- engine configuration -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("section", "message"),
    [
        ("yes", "must be a mapping"),
        ({"paths": "rules"}, "must be a list"),
        ({"enabled": True, "folders": []}, "unknown key"),
    ],
)
def test_sigma_config_errors(section, message):
    with pytest.raises(ConfigurationError, match=message):
        DetectionEngine.from_dict({"sigma": section})


def test_sigma_can_be_disabled():
    engine = DetectionEngine.from_dict({"sigma": {"enabled": False, "paths": ["rules/sigma"]}})
    assert engine.sigma_rules == []


def test_timeframe_units(tmp_path):
    from boru.sigma.rule import _parse_timeframe

    assert _parse_timeframe("90s") == timedelta(seconds=90)
    assert _parse_timeframe("2h") == timedelta(hours=2)
    assert _parse_timeframe("1d") == timedelta(days=1)
