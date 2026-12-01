import pytest

from boru.core.config import PROJECT_ROOT
from boru.core.exceptions import ConfigurationError
from boru.detection import ALL_RULES, DetectionEngine
from boru.detection.base import DetectionRule
from boru.models.event import EventType as T
from boru.models.event import Severity
from tests.factories import series


def test_default_engine_has_all_rules():
    assert len(DetectionEngine.default().rules) == len(ALL_RULES) == 7


def test_shipped_config_is_valid():
    engine = DetectionEngine.from_file(PROJECT_ROOT / "config" / "rules.yaml")
    built_in = {r.rule_id for r in ALL_RULES}
    assert built_in <= {r.rule_id for r in engine.rules}
    assert len(engine.sigma_rules) == 5  # rules/sigma: 5 alerting rules (+2 building blocks)
    assert engine.sigma_skipped == []


def test_params_and_severity_override():
    engine = DetectionEngine.from_dict(
        {"rules": {"BORU-AUTH-001": {"severity": "critical", "params": {"threshold": 3}}}}
    )
    rule = next(r for r in engine.rules if r.rule_id == "BORU-AUTH-001")
    assert rule.params.threshold == 3
    assert rule.severity is Severity.CRITICAL
    alerts = engine.run(series(T.AUTH_LOGIN_FAILURE, 3, 10, username="bob")).alerts
    assert [a.severity for a in alerts] == [Severity.CRITICAL]


def test_disabled_rule_is_reported_not_run():
    engine = DetectionEngine.from_dict({"rules": {"BORU-FREQ-001": {"enabled": False}}})
    result = engine.run([])
    freq = next(r for r in result.runs if r.rule_id == "BORU-FREQ-001")
    assert freq.enabled is False
    assert len(engine.rules) == 6


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"rules": {"BORU-NOPE": {}}}, "unknown rule"),
        ({"rules": {"BORU-AUTH-001": {"params": {"treshold": 5}}}}, "treshold"),
        ({"rules": {"BORU-AUTH-001": {"params": {"threshold": 1}}}}, "threshold"),
        ({"rules": {"BORU-AUTH-001": {"severity": "extreme"}}}, "invalid severity"),
        ({"rules": {"BORU-AUTH-001": {"enabeld": True}}}, "unknown key"),
        ({"rules": ["BORU-AUTH-001"]}, "mapping"),
    ],
)
def test_invalid_config_fails_fast(config, message):
    with pytest.raises(ConfigurationError, match=message):
        DetectionEngine.from_dict(config)


def test_invalid_yaml_file(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text("rules: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="invalid YAML"):
        DetectionEngine.from_file(path)


def test_missing_rules_file(tmp_path):
    with pytest.raises(ConfigurationError, match="not found"):
        DetectionEngine.from_file(tmp_path / "nope.yaml")


class _Broken(DetectionRule):
    rule_id = "BORU-TEST-BROKEN"
    name = "broken"
    description = "always fails"
    default_severity = Severity.LOW

    def evaluate(self, events):
        raise RuntimeError("boom")


def test_failing_rule_is_isolated():
    engine = DetectionEngine([_Broken(), *DetectionEngine.default().rules])
    result = engine.run(series(T.AUTH_LOGIN_FAILURE, 8, 10, username="bob"))
    assert [r.rule_id for r in result.errors] == ["BORU-TEST-BROKEN"]
    assert "boom" in result.errors[0].error
    assert any(a.rule_id == "BORU-AUTH-001" for a in result.alerts)
