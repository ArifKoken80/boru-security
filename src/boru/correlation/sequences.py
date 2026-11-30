"""Sequence rules: multi-stage patterns across event types.

A single-type rule sees "8 denies" or "1 successful login"; neither is alarming on
its own. A sequence rule sees the *order*: blocked first, then authenticated from the
same place. These rules reuse the ``DetectionRule`` interface so their output is an
ordinary ``Alert`` (rule IDs ``BORU-CORR-*``) and flows into incident grouping.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import timedelta

from pydantic import Field

from boru.detection.base import DetectionRule, RuleParams
from boru.detection.windows import group_by, split_bursts
from boru.models.alert import Alert
from boru.models.event import EventType, NormalizedEvent, Severity

Events = Sequence[NormalizedEvent]


def _minutes_between(a: NormalizedEvent, b: NormalizedEvent) -> float:
    return round((b.timestamp - a.timestamp).total_seconds() / 60, 1)


class DenyThenSuccessParams(RuleParams):
    min_denies: int = Field(default=3, ge=1)
    window_minutes: float = Field(default=60, gt=0)


class DenyThenSuccess(DetectionRule):
    rule_id = "BORU-CORR-001"
    name = "Denied connections followed by successful login"
    description = (
        "A source IP is blocked by the firewall several times and then authenticates successfully."
    )
    default_severity = Severity.HIGH
    mitre_attack = ("T1046", "T1078")
    recommended_actions = (
        "Verify with the account owner that the successful login was theirs.",
        "Review which ports were probed before the login (e.g. SSH, RDP, SMB).",
        "Check what the session did after authenticating.",
        "If unexplained, reset the account's credentials and review MFA status.",
    )
    Params = DenyThenSuccessParams

    def evaluate(self, events: Events) -> list[Alert]:
        p: DenyThenSuccessParams = self.params  # type: ignore[assignment]
        window = timedelta(minutes=p.window_minutes)
        denies = [e for e in events if e.event_type is EventType.NETWORK_CONNECTION_DENIED]
        logins = group_by(
            [e for e in events if e.event_type is EventType.AUTH_LOGIN_SUCCESS],
            lambda e: e.source_ip,
        )
        alerts = []
        for ip, ip_denies in group_by(denies, lambda e: e.source_ip).items():
            if ip not in logins:
                continue
            for burst in split_bursts(ip_denies, window):
                if len(burst) < p.min_denies:
                    continue
                last = burst[-1]
                following = [
                    e
                    for e in logins[ip]
                    if burst[0].timestamp < e.timestamp <= last.timestamp + window
                ]
                if not following:
                    continue
                users = sorted({e.username for e in following if e.username})
                ports = Counter(e.destination_port for e in burst)
                gap = _minutes_between(last, following[0])
                alerts.append(
                    self.make_alert(
                        [*burst, *following],
                        detected_at_event=following[0],
                        entity_type="source_ip",
                        entity_value=ip,
                        reason=(
                            f"{len(burst)} connections from {ip} were denied by the firewall "
                            f"(ports {', '.join(str(x) for x in sorted(ports))}), then "
                            f"{len(following)} successful login(s) as {', '.join(users) or '?'} "
                            f"came from the same IP {gap} min after the last denial. "
                            "Being blocked on some services and then authenticating is "
                            "consistent with credential use after reconnaissance."
                        ),
                        evidence={
                            "denied_count": len(burst),
                            "denied_ports": {str(k): v for k, v in sorted(ports.items())},
                            "successful_logins": len(following),
                            "usernames": users,
                            "minutes_after_last_denial": gap,
                            "window_minutes": p.window_minutes,
                        },
                    )
                )
        return alerts


class FailuresThenSuccessParams(RuleParams):
    min_failures: int = Field(default=3, ge=1)
    window_minutes: float = Field(default=30, gt=0)


class FailuresThenSuccess(DetectionRule):
    rule_id = "BORU-CORR-002"
    name = "Failed logins followed by success"
    description = "Several failed logins for an account, then a successful login for it."
    default_severity = Severity.HIGH
    mitre_attack = ("T1110", "T1078")
    recommended_actions = (
        "Confirm with the user whether they mistyped their password repeatedly.",
        "Compare the IPs of the failures with the IP of the success.",
        "If the success came from an unfamiliar IP, treat the credentials as compromised.",
    )
    Params = FailuresThenSuccessParams

    def evaluate(self, events: Events) -> list[Alert]:
        p: FailuresThenSuccessParams = self.params  # type: ignore[assignment]
        window = timedelta(minutes=p.window_minutes)
        failures = [e for e in events if e.event_type is EventType.AUTH_LOGIN_FAILURE]
        successes = group_by(
            [e for e in events if e.event_type is EventType.AUTH_LOGIN_SUCCESS],
            lambda e: e.username,
        )
        alerts = []
        for user, user_failures in group_by(failures, lambda e: e.username).items():
            if user not in successes:
                continue
            for burst in split_bursts(user_failures, window):
                if len(burst) < p.min_failures:
                    continue
                last = burst[-1]
                success = next(
                    (
                        e
                        for e in successes[user]
                        if last.timestamp < e.timestamp <= last.timestamp + window
                    ),
                    None,
                )
                if success is None:
                    continue
                failure_ips = sorted({e.source_ip for e in burst if e.source_ip})
                new_ip = success.source_ip not in failure_ips
                reason = (
                    f"{len(burst)} failed logins for '{user}' were followed by a successful login "
                    f"{_minutes_between(last, success)} min later from {success.source_ip}"
                )
                reason += (
                    " — a different IP than the failures." if new_ip else " (same IP as failures)."
                )
                alerts.append(
                    self.make_alert(
                        [*burst, success],
                        detected_at_event=success,
                        entity_type="username",
                        entity_value=user,
                        reason=reason,
                        evidence={
                            "failure_count": len(burst),
                            "failure_source_ips": failure_ips,
                            "success_source_ip": success.source_ip,
                            "success_from_new_ip": new_ip,
                            "minutes_after_last_failure": _minutes_between(last, success),
                        },
                    )
                )
        return alerts


SEQUENCE_RULES: tuple[type[DetectionRule], ...] = (DenyThenSuccess, FailuresThenSuccess)
