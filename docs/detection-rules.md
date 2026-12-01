# Detection Rules

> Besides the built-in rules below, BÖRÜ runs [Sigma rules](sigma.md) from `rules/sigma/`.

BÖRÜ Detect evaluates `NormalizedEvent`s with seven configurable rules
(`src/boru/detection/rules.py`, tuned in `config/rules.yaml`).

> **Alerts are risk indicators, not confirmed incidents.** Every alert states
> *why* it fired, with numbers, and lists the events that prove it. Wording such as
> "consistent with password spraying" is deliberate: confirmation is an analyst's job.

## How rules work

Most rules use the same two building blocks (`detection/windows.py`):

1. **Group** events by an entity (account or source IP).
2. **Split into bursts**: a new burst starts when the gap between consecutive events
   exceeds the rule's window. One burst produces at most one alert, so a 40-attempt
   brute force yields one alert, not 31 overlapping ones.
3. **Sliding-window scan** over each burst: the highest count (or distinct count) seen
   in any window of `window_minutes`. If it reaches `threshold`, the rule fires.
   `detected_at` is the event at which the threshold was first reached.

Rules are pure functions of their input events. They do not read the database or the
network, take no automatic action, and are deterministic: the same events always
yield the same alerts with the same `alert_id`.

**Batch analysis note.** BÖRÜ analyses a complete set of logs after the fact. The
baseline used by `BORU-AUTH-002` therefore includes logins both before and after the
event being evaluated (leave-one-out). A streaming system would use past events only.

## Every alert contains

| Field | Meaning |
|---|---|
| `alert_id` | Deterministic hash of rule ID + related event IDs |
| `rule_id`, `rule_name`, `description` | What the rule looks for |
| `severity` | From config (or dynamic for `BORU-ADMIN-001`) |
| `detected_at`, `window_start`, `window_end` | Event times |
| `entity_type`, `entity_value` | The account or IP the alert is about |
| `event_ids` | All related events (traceable to file and line via provenance) |
| `reason` | Human-readable trigger explanation with numbers |
| `evidence` | Structured facts (counts, distinct values, thresholds) |
| `recommended_actions` | Defensive investigation steps |
| `mitre_attack` | MITRE ATT&CK technique IDs |

---

## BORU-AUTH-001: Repeated failed authentication

| | |
|---|---|
| Looks for | `auth.login.failure` for the **same account** |
| Fires when | ≥ `threshold` (8) failures within `window_minutes` (10) |
| Entity | username |
| Severity | high |
| ATT&CK | T1110.001 Brute Force: Password Guessing |
| Evidence | failure count, source IPs, lockout observed, failure reasons |

**Why per account:** it catches guessing against one account even when the attempts
are distributed across IPs. **Known false positives:** a script or service with an
expired stored password retrying in a loop. Check the `source_ips` evidence for an
internal server.

## BORU-AUTH-002: Authentication outside user's baseline hours

| | |
|---|---|
| Looks for | `auth.login.success` per user |
| Fires when | The login's time of day is more than `tolerance_hours` (4.5) from **every** other login of the same user, and the user has ≥ `min_baseline_logins` (5) other logins |
| Entity | username |
| Severity | medium |
| ATT&CK | T1078 Valid Accounts |

Distances are circular (23:00 and 01:00 are 2 h apart, not 22 h). A per-user
baseline means a service account that logs in every night at 01:00 is normal *for
that account*. **Known false positives:** travel, on-call work, shift changes.
Users with little history are skipped instead of being guessed about.

## BORU-AUTH-003: Multiple account failures from one source

| | |
|---|---|
| Looks for | `auth.login.failure` per **source IP** |
| Fires when | ≥ `threshold` (5) **distinct accounts** fail within `window_minutes` (30) |
| Entity | source IP |
| Severity | high |
| ATT&CK | T1110.003 Brute Force: Password Spraying |
| Evidence | accounts targeted, failures for non-existent accounts |

Complements AUTH-001: spraying uses few attempts per account to stay under per-account
lockout thresholds, so it is invisible to AUTH-001. **Known false positives:** a shared
NAT/proxy/VPN address in front of many users. Check whether the IP is internal.

## BORU-ACCESS-001: Access denial anomaly

| | |
|---|---|
| Looks for | `web.request.forbidden` (HTTP 401/403) |
| Fires when | ≥ `threshold` (10) within `window_minutes` (15) |
| Entity | the username if authenticated, otherwise the source IP |
| Severity | medium |
| ATT&CK | T1083 File and Directory Discovery |

**Known false positives:** a recent role change or a broken permission after a
deployment. In those cases many users are usually affected, not one.

## BORU-ADMIN-001: Unusual administrative activity

| | |
|---|---|
| Looks for | `admin.*` events, grouped into sessions per administrator (`session_gap_minutes`, 60) |
| Indicators | (a) action outside business hours (`business_start_hour`–`business_end_hour`, weekdays, `utc_offset_hours`); (b) privilege change matching `sensitive_keywords` (admin, root, sudo…); (c) an account created **and** granted privileges in the same session |
| Fires when | (a) or (b) is present |
| Severity | **dynamic**: medium for one indicator, high when two or more combine |
| ATT&CK | T1098 Account Manipulation, T1136 Create Account |
| Evidence | actions, targets, sensitive grants, the admin's preceding login |

Routine daytime work (password resets, user edits) does not fire. **Known false
positives:** approved maintenance windows. Correlate with change tickets.

## BORU-FREQ-001: Suspicious event frequency

| | |
|---|---|
| Looks for | Any events per source IP |
| Fires when | ≥ `threshold` (40) events within `window_minutes` (5) |
| Entity | source IP |
| Severity | medium |
| ATT&CK | T1595 Active Scanning |

A deliberately generic volume rule. On its own it is weak evidence. It becomes
valuable when correlated with a specific rule for the same source (Phase 5).
**Known false positives:** monitoring systems, backup jobs, busy shared hosts.

## BORU-RES-001: Failed access to many different resources

| | |
|---|---|
| Looks for | Failed web requests (401/403/404/5xx) per source IP |
| Fires when | ≥ `threshold` (15) **distinct resources** within `window_minutes` (10) |
| Entity | source IP |
| Severity | medium |
| ATT&CK | T1595.003 Active Scanning: Wordlist Scanning |
| Evidence | sample paths, status codes, user agents |

Counting *distinct* paths means a browser repeatedly fetching one missing
`favicon.ico` does not fire. **Known false positives:** link checkers and broken
deployments referencing many missing assets.

---

## Validation against synthetic ground truth

`tests/integration/test_detection_scenarios.py` runs all rules on the sample week and
checks two things:

- **Recall:** each injected scenario (S1–S9) produces its expected alert(s).
- **Precision:** every alert maps to an injected scenario. Benign baseline activity
  (occasional typos, nightly service-account logins, routine admin work, background
  perimeter denies) produces no alerts.

| Scenario | Expected alert(s) |
|---|---|
| S1 brute force | AUTH-001 |
| S2 password spraying | AUTH-003 |
| S3 denies then successful login | AUTH-002 (the sequence itself is correlated in Phase 5) |
| S4 off-hours admin | ADMIN-001 (high), AUTH-002 |
| S5 web enumeration | RES-001, FREQ-001 |
| S6 unusual login time | AUTH-002 |
| S7 repeated 403s | ACCESS-001 |
| S8 failed RDP logons then success (Windows log) | AUTH-002 (the sequence itself is CORR-002) |
| S9 SSH brute force, login, sudo privilege change (Linux syslog) | AUTH-001, ADMIN-001 (high: off-hours + sudo grant); the sequence is CORR-002 |

These numbers describe behaviour on synthetic data built for this project. They are
not a claim about detection performance on real-world traffic.

## Tuning

Edit `config/rules.yaml`. Invalid values (a typo in a parameter name, `threshold: 1`,
an unknown severity) are rejected when the engine loads, never ignored silently.
Set `enabled: false` to disable a rule. It is then reported as disabled in the run summary.

## Adding a rule

1. Subclass `DetectionRule` and set `rule_id`, `name`, `description`,
   `default_severity`, `mitre_attack`, `recommended_actions`, and a `Params` model.
2. Implement `evaluate(events) -> list[Alert]` using `self.make_alert(...)`.
3. Add it to `ALL_RULES`, add a config entry, and write positive **and** negative tests.
