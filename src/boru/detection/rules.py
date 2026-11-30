"""BÖRÜ detection rules.

Every rule:
- states the exact condition that triggered it in ``reason`` (numbers included),
- attaches the events that prove it (``event_ids``) and a structured ``evidence`` dict,
- recommends *investigation* steps; nothing here takes automatic action,
- uses wording such as "consistent with", never "attack confirmed".

See ``docs/detection-rules.md`` for rationale, tuning and known false positives.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import timedelta

from pydantic import Field

from boru.detection.base import DetectionRule, RuleParams, WindowParams
from boru.detection.windows import distinct, group_by, split_bursts, window_scan
from boru.models.alert import Alert
from boru.models.event import EventCategory, EventOutcome, EventType, NormalizedEvent, Severity

Events = Sequence[NormalizedEvent]


def _minutes(value: float) -> str:
    return f"{value:g} min"


def _hour_of_day(event: NormalizedEvent, offset_hours: float = 0.0) -> float:
    t = event.timestamp + timedelta(hours=offset_hours)
    return t.hour + t.minute / 60 + t.second / 3600


def _circular_hour_distance(a: float, b: float) -> float:
    d = abs(a - b) % 24
    return min(d, 24 - d)


def _fmt_hour(h: float) -> str:
    return f"{int(h):02d}:{round((h % 1) * 60) % 60:02d}"


# ---------------------------------------------------------------------------------
# 1. Repeated failed authentication against one account
# ---------------------------------------------------------------------------------


class AuthFailureParams(WindowParams):
    threshold: int = Field(default=8, ge=2)
    window_minutes: float = Field(default=10, gt=0)


class RepeatedFailedAuthentication(DetectionRule):
    rule_id = "BORU-AUTH-001"
    name = "Repeated failed authentication"
    description = "Many failed logins against a single account within a short time window."
    default_severity = Severity.HIGH
    mitre_attack = ("T1110.001",)
    recommended_actions = (
        "Confirm with the account owner whether these attempts were theirs.",
        "Review the source IP(s): internal or external, known or first seen?",
        "Check for any successful login for this account after the failures.",
        "If the account is a service account, verify where its credentials are stored.",
    )
    Params = AuthFailureParams

    def evaluate(self, events: Events) -> list[Alert]:
        p: AuthFailureParams = self.params  # type: ignore[assignment]
        failures = [e for e in events if e.event_type is EventType.AUTH_LOGIN_FAILURE]
        lockouts = [e for e in events if e.event_type is EventType.AUTH_ACCOUNT_LOCKOUT]
        alerts = []
        for user, user_events in group_by(failures, lambda e: e.username).items():
            for burst in split_bursts(user_events, p.window):
                scan = window_scan(burst, p.window, p.threshold)
                if not scan.crossed:
                    continue
                start, end = burst[0].timestamp, burst[-1].timestamp + p.window
                locked = [e for e in lockouts if e.username == user and start <= e.timestamp <= end]
                ips = sorted({e.source_ip for e in burst if e.source_ip})
                reason = (
                    f"{scan.max_value} failed logins for account '{user}' within "
                    f"{_minutes(p.window_minutes)} (threshold {p.threshold}); "
                    f"{len(burst)} failures in this burst from {len(ips)} source IP(s)."
                )
                if locked:
                    reason += " The account was locked out during this activity."
                alerts.append(
                    self.make_alert(
                        [*burst, *locked],
                        detected_at_event=burst[scan.crossed_index],
                        entity_type="username",
                        entity_value=user,
                        reason=reason,
                        evidence={
                            "failure_count": len(burst),
                            "max_in_window": scan.max_value,
                            "threshold": p.threshold,
                            "window_minutes": p.window_minutes,
                            "source_ips": ips,
                            "lockout_observed": bool(locked),
                            "failure_reasons": dict(
                                Counter(e.metadata.get("reason", "unspecified") for e in burst)
                            ),
                        },
                    )
                )
        return alerts


# ---------------------------------------------------------------------------------
# 2. Authentication outside the user's usual hours
# ---------------------------------------------------------------------------------


class UnusualAuthParams(RuleParams):
    min_baseline_logins: int = Field(default=5, ge=2)
    tolerance_hours: float = Field(default=4.5, gt=0, lt=12)


class UnusualAuthenticationTime(DetectionRule):
    rule_id = "BORU-AUTH-002"
    name = "Authentication outside user's baseline hours"
    description = "Successful login at a time of day far from every other login of the same user."
    default_severity = Severity.MEDIUM
    mitre_attack = ("T1078",)
    recommended_actions = (
        "Ask the user (via a separate channel) whether they logged in at this time.",
        "Check whether the source IP is the user's usual workstation or VPN address.",
        "Review what the session did after login (admin actions, data access).",
    )
    Params = UnusualAuthParams

    def evaluate(self, events: Events) -> list[Alert]:
        p: UnusualAuthParams = self.params  # type: ignore[assignment]
        logins = [e for e in events if e.event_type is EventType.AUTH_LOGIN_SUCCESS]
        alerts = []
        for user, user_logins in group_by(logins, lambda e: e.username).items():
            if len(user_logins) - 1 < p.min_baseline_logins:
                continue  # not enough history to define "normal"
            hours = [_hour_of_day(e) for e in user_logins]
            for i, event in enumerate(user_logins):
                baseline = hours[:i] + hours[i + 1 :]  # leave-one-out baseline
                nearest = min(baseline, key=lambda h: _circular_hour_distance(hours[i], h))
                distance = _circular_hour_distance(hours[i], nearest)
                if distance <= p.tolerance_hours:
                    continue
                alerts.append(
                    self.make_alert(
                        [event],
                        detected_at_event=event,
                        entity_type="username",
                        entity_value=user,
                        reason=(
                            f"'{user}' logged in at {_fmt_hour(hours[i])} UTC "
                            f"from {event.source_ip}; "
                            f"the closest of their {len(baseline)} other logins is at "
                            f"{_fmt_hour(nearest)} ({distance:.1f} h away, tolerance "
                            f"{p.tolerance_hours:g} h)."
                        ),
                        evidence={
                            "login_hour_utc": _fmt_hour(hours[i]),
                            "nearest_baseline_hour_utc": _fmt_hour(nearest),
                            "distance_hours": round(distance, 2),
                            "tolerance_hours": p.tolerance_hours,
                            "baseline_login_count": len(baseline),
                            "source_ip": event.source_ip,
                        },
                    )
                )
        return alerts


# ---------------------------------------------------------------------------------
# 3. Many different accounts failing from one source IP (password spraying)
# ---------------------------------------------------------------------------------


class SprayParams(WindowParams):
    threshold: int = Field(default=5, ge=2, description="Distinct accounts.")
    window_minutes: float = Field(default=30, gt=0)


class MultipleAccountFailuresFromSource(DetectionRule):
    rule_id = "BORU-AUTH-003"
    name = "Multiple account failures from one source"
    description = "One source IP fails to authenticate as many different accounts."
    default_severity = Severity.HIGH
    mitre_attack = ("T1110.003",)
    recommended_actions = (
        "Determine whether the source IP belongs to a shared system (proxy, NAT, VPN).",
        "Check every targeted account for a subsequent successful login.",
        "Consider blocking the source at the perimeter if it is external and unexplained.",
        "Review whether targeted usernames are valid (enumeration indicator).",
    )
    Params = SprayParams

    def evaluate(self, events: Events) -> list[Alert]:
        p: SprayParams = self.params  # type: ignore[assignment]
        failures = [e for e in events if e.event_type is EventType.AUTH_LOGIN_FAILURE]
        alerts = []
        for ip, ip_events in group_by(failures, lambda e: e.source_ip).items():
            for burst in split_bursts(ip_events, p.window):
                scan = window_scan(burst, p.window, p.threshold, distinct("username"))
                if not scan.crossed:
                    continue
                accounts = sorted({e.username for e in burst if e.username})
                unknown = sum(e.metadata.get("reason") == "unknown user" for e in burst)
                alerts.append(
                    self.make_alert(
                        burst,
                        detected_at_event=burst[scan.crossed_index],
                        entity_type="source_ip",
                        entity_value=ip,
                        reason=(
                            f"{ip} failed to log in as {scan.max_value} different accounts within "
                            f"{_minutes(p.window_minutes)} (threshold {p.threshold}); "
                            f"{len(burst)} failures across {len(accounts)} accounts in this burst. "
                            "Few attempts per account across many accounts is consistent with "
                            "password spraying."
                        ),
                        evidence={
                            "distinct_accounts": len(accounts),
                            "accounts": accounts,
                            "failure_count": len(burst),
                            "unknown_account_failures": unknown,
                            "max_accounts_in_window": scan.max_value,
                            "threshold": p.threshold,
                            "window_minutes": p.window_minutes,
                        },
                    )
                )
        return alerts


# ---------------------------------------------------------------------------------
# 4. Access denial anomaly (repeated HTTP 401/403)
# ---------------------------------------------------------------------------------


class AccessDenialParams(WindowParams):
    threshold: int = Field(default=10, ge=2)
    window_minutes: float = Field(default=15, gt=0)


class AccessDenialAnomaly(DetectionRule):
    rule_id = "BORU-ACCESS-001"
    name = "Access denial anomaly"
    description = "Repeated authorization failures (HTTP 401/403) for one user or source."
    default_severity = Severity.MEDIUM
    mitre_attack = ("T1083",)
    recommended_actions = (
        "Check whether the user's role recently changed or a permission is misconfigured.",
        "Review which resources were requested and whether they match the user's job.",
        "Contact the user's manager if the access pattern is not explained.",
    )
    Params = AccessDenialParams

    def evaluate(self, events: Events) -> list[Alert]:
        p: AccessDenialParams = self.params  # type: ignore[assignment]
        denied = [e for e in events if e.event_type is EventType.WEB_REQUEST_FORBIDDEN]
        # Attribute to the authenticated user when known, otherwise to the source IP.
        groups = group_by(
            denied,
            lambda e: ("username", e.username) if e.username else ("source_ip", e.source_ip),
        )
        alerts = []
        for (entity_type, entity), group in groups.items():
            if entity is None:
                continue
            for burst in split_bursts(group, p.window):
                scan = window_scan(burst, p.window, p.threshold)
                if not scan.crossed:
                    continue
                resources = Counter(e.resource for e in burst)
                alerts.append(
                    self.make_alert(
                        burst,
                        detected_at_event=burst[scan.crossed_index],
                        entity_type=entity_type,
                        entity_value=entity,
                        reason=(
                            f"{scan.max_value} denied requests (401/403) for {entity_type} "
                            f"'{entity}' within {_minutes(p.window_minutes)} (threshold "
                            f"{p.threshold}); {len(burst)} denials across "
                            f"{len(resources)} resources."
                        ),
                        evidence={
                            "denied_count": len(burst),
                            "max_in_window": scan.max_value,
                            "distinct_resources": len(resources),
                            "top_resources": dict(resources.most_common(5)),
                            "source_ips": sorted({e.source_ip for e in burst if e.source_ip}),
                            "threshold": p.threshold,
                            "window_minutes": p.window_minutes,
                        },
                    )
                )
        return alerts


# ---------------------------------------------------------------------------------
# 5. Unusual administrative activity
# ---------------------------------------------------------------------------------


class AdminActivityParams(RuleParams):
    business_start_hour: int = Field(default=7, ge=0, le=23)
    business_end_hour: int = Field(default=19, ge=1, le=24)
    utc_offset_hours: float = Field(default=0, ge=-12, le=14)
    weekdays_only: bool = True
    session_gap_minutes: float = Field(default=60, gt=0)
    sensitive_keywords: tuple[str, ...] = ("admin", "root", "sudo", "privileged", "wheel")


class UnusualAdministrativeActivity(DetectionRule):
    rule_id = "BORU-ADMIN-001"
    name = "Unusual administrative activity"
    description = (
        "Administrative actions outside business hours, or grants to sensitive privileged groups."
    )
    default_severity = Severity.MEDIUM
    mitre_attack = ("T1098", "T1136")
    recommended_actions = (
        "Verify the actions against an approved change request or ticket.",
        "Confirm with the administrator that they performed these actions.",
        "Review any accounts created or granted privileges; disable them if unexplained.",
        "Check how the administrator authenticated (source host, time, MFA).",
    )
    Params = AdminActivityParams

    def _in_business_hours(self, event: NormalizedEvent) -> bool:
        p: AdminActivityParams = self.params  # type: ignore[assignment]
        local = event.timestamp + timedelta(hours=p.utc_offset_hours)
        if p.weekdays_only and local.weekday() >= 5:
            return False
        return p.business_start_hour <= local.hour < p.business_end_hour

    def _is_sensitive(self, event: NormalizedEvent) -> bool:
        p: AdminActivityParams = self.params  # type: ignore[assignment]
        if event.event_type is not EventType.ADMIN_PRIVILEGE_CHANGE:
            return False
        text = f"{event.metadata.get('reason', '')} {event.description}".lower()
        return any(k in text for k in p.sensitive_keywords)

    def evaluate(self, events: Events) -> list[Alert]:
        p: AdminActivityParams = self.params  # type: ignore[assignment]
        gap = timedelta(minutes=p.session_gap_minutes)
        admin = [e for e in events if e.category is EventCategory.ADMINISTRATION]
        logins = [e for e in events if e.event_type is EventType.AUTH_LOGIN_SUCCESS]
        alerts = []
        for actor, actor_events in group_by(admin, lambda e: e.username).items():
            for burst in split_bursts(actor_events, gap):
                off_hours = [e for e in burst if not self._in_business_hours(e)]
                sensitive = [e for e in burst if self._is_sensitive(e)]
                created = {
                    e.target_username for e in burst if e.event_type is EventType.ADMIN_USER_CREATED
                }
                created_and_granted = sorted(
                    {e.target_username for e in sensitive if e.target_username in created}
                )
                if not off_hours and not sensitive:
                    continue

                indicators = []
                if off_hours:
                    indicators.append(f"{len(off_hours)} action(s) outside business hours")
                if sensitive:
                    indicators.append(f"{len(sensitive)} grant(s) to a sensitive privileged group")
                if created_and_granted:
                    indicators.append(
                        f"account(s) {', '.join(created_and_granted)} created and granted "
                        "privileges in the same session"
                    )
                strong = sum(bool(x) for x in (off_hours, sensitive, created_and_granted))
                severity = Severity.HIGH if strong >= 2 else Severity.MEDIUM

                start = burst[0].timestamp - gap
                session_logins = [
                    e
                    for e in logins
                    if e.username == actor and start <= e.timestamp <= burst[0].timestamp
                ]
                trigger = (off_hours or sensitive)[0]
                alerts.append(
                    self.make_alert(
                        [*session_logins, *burst],
                        detected_at_event=trigger,
                        entity_type="username",
                        entity_value=actor,
                        severity=severity,
                        reason=(
                            f"Administrator '{actor}' performed {len(burst)} administrative "
                            f"action(s): {'; '.join(indicators)}."
                        ),
                        evidence={
                            "actions": [e.event_type.value for e in burst],
                            "targets": sorted(
                                {e.target_username for e in burst if e.target_username}
                            ),
                            "off_hours_actions": len(off_hours),
                            "sensitive_grants": [e.metadata.get("reason") for e in sensitive],
                            "created_and_granted": created_and_granted,
                            "business_hours": f"{p.business_start_hour:02d}:00-"
                            f"{p.business_end_hour:02d}:00 (UTC{p.utc_offset_hours:+g})",
                        },
                    )
                )
        return alerts


# ---------------------------------------------------------------------------------
# 6. Suspicious event frequency from one source
# ---------------------------------------------------------------------------------


class FrequencyParams(WindowParams):
    threshold: int = Field(default=40, ge=2)
    window_minutes: float = Field(default=5, gt=0)


class SuspiciousEventFrequency(DetectionRule):
    rule_id = "BORU-FREQ-001"
    name = "Suspicious event frequency"
    description = "Unusually high number of events of any type from one source IP."
    default_severity = Severity.MEDIUM
    mitre_attack = ("T1595",)
    recommended_actions = (
        "Identify the system behind the source IP and whether it runs automation.",
        "Break the activity down by event type to understand what it was doing.",
        "Correlate with other alerts for the same source.",
    )
    Params = FrequencyParams

    def evaluate(self, events: Events) -> list[Alert]:
        p: FrequencyParams = self.params  # type: ignore[assignment]
        alerts = []
        for ip, ip_events in group_by(events, lambda e: e.source_ip).items():
            for burst in split_bursts(ip_events, p.window):
                if len(burst) < p.threshold:
                    continue
                scan = window_scan(burst, p.window, p.threshold)
                if not scan.crossed:
                    continue
                by_type = Counter(e.event_type.value for e in burst)
                alerts.append(
                    self.make_alert(
                        burst,
                        detected_at_event=burst[scan.crossed_index],
                        entity_type="source_ip",
                        entity_value=ip,
                        reason=(
                            f"{scan.max_value} events from {ip} within "
                            f"{_minutes(p.window_minutes)} (threshold {p.threshold}); "
                            f"most common: {by_type.most_common(1)[0][0]}."
                        ),
                        evidence={
                            "event_count": len(burst),
                            "max_in_window": scan.max_value,
                            "by_event_type": dict(by_type.most_common()),
                            "by_source": dict(Counter(e.source for e in burst)),
                            "threshold": p.threshold,
                            "window_minutes": p.window_minutes,
                        },
                    )
                )
        return alerts


# ---------------------------------------------------------------------------------
# 7. Repeated failed access to many different resources (enumeration)
# ---------------------------------------------------------------------------------


class ResourceParams(WindowParams):
    threshold: int = Field(default=15, ge=2, description="Distinct resources.")
    window_minutes: float = Field(default=10, gt=0)


class RepeatedAccessDifferentResources(DetectionRule):
    rule_id = "BORU-RES-001"
    name = "Failed access to many different resources"
    description = "One source receives errors (401/403/404) for many distinct web resources."
    default_severity = Severity.MEDIUM
    mitre_attack = ("T1595.003",)
    recommended_actions = (
        "Review the requested paths for known sensitive files (.env, .git, backups).",
        "Check whether any request from this source returned a success status.",
        "Consider rate limiting or blocking the source if it is external.",
    )
    Params = ResourceParams

    def evaluate(self, events: Events) -> list[Alert]:
        p: ResourceParams = self.params  # type: ignore[assignment]
        failed = [
            e
            for e in events
            if e.category is EventCategory.WEB and e.outcome is EventOutcome.FAILURE
        ]
        alerts = []
        for ip, ip_events in group_by(failed, lambda e: e.source_ip).items():
            for burst in split_bursts(ip_events, p.window):
                scan = window_scan(burst, p.window, p.threshold, distinct("resource"))
                if not scan.crossed:
                    continue
                resources = sorted({e.resource for e in burst if e.resource})
                statuses = Counter(e.metadata.get("http_status") for e in burst)
                alerts.append(
                    self.make_alert(
                        burst,
                        detected_at_event=burst[scan.crossed_index],
                        entity_type="source_ip",
                        entity_value=ip,
                        reason=(
                            f"{ip} received errors for {scan.max_value} distinct resources within "
                            f"{_minutes(p.window_minutes)} (threshold {p.threshold}); "
                            f"{len(resources)} distinct resources in total. This is consistent "
                            "with automated path enumeration."
                        ),
                        evidence={
                            "distinct_resources": len(resources),
                            "sample_resources": resources[:10],
                            "status_counts": {str(k): v for k, v in statuses.most_common()},
                            "request_count": len(burst),
                            "user_agents": sorted(
                                {e.metadata.get("user_agent") or "-" for e in burst}
                            ),
                            "threshold": p.threshold,
                            "window_minutes": p.window_minutes,
                        },
                    )
                )
        return alerts


ALL_RULES: tuple[type[DetectionRule], ...] = (
    RepeatedFailedAuthentication,
    UnusualAuthenticationTime,
    MultipleAccountFailuresFromSource,
    AccessDenialAnomaly,
    UnusualAdministrativeActivity,
    SuspiciousEventFrequency,
    RepeatedAccessDifferentResources,
)
RULES_BY_ID: dict[str, type[DetectionRule]] = {r.rule_id: r for r in ALL_RULES}
