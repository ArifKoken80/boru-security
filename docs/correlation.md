# Correlation (BÖRÜ Trace)

Detection rules look at one kind of pattern each. Correlation answers two further
questions:

1. **Is there a multi-stage sequence that no single rule can see?** → *sequence rules*
2. **Which alerts describe the same activity?** → *incident grouping*

```
events ──► detection rules ──► alerts ─┐
   │                                   ├──► grouping ──► incidents
   └────► sequence rules ──► alerts ───┘
```

Configuration lives in the `correlation:` section of `config/rules.yaml`.

## Sequence rules

Sequence rules implement the same `DetectionRule` interface as detection rules, so their
output is an ordinary `Alert` with full evidence. They use `BORU-CORR-*` rule IDs.

### BORU-CORR-001: Denied connections followed by successful login

| | |
|---|---|
| Stage 1 | ≥ `min_denies` (3) `network.connection.denied` from IP *X* (one burst) |
| Stage 2 | `auth.login.success` from the **same** IP *X* within `window_minutes` (60) after the last denial |
| Entity | source IP |
| Severity | high |
| ATT&CK | T1046 Network Service Discovery, T1078 Valid Accounts |

Neither stage is alarming alone. Perimeter denies are constant Internet background
noise, and successful logins are routine. The **order** is what matters: a source
that probes blocked services (SSH, RDP, SMB) and then authenticates successfully.

### BORU-CORR-002: Failed logins followed by success

| | |
|---|---|
| Stage 1 | ≥ `min_failures` (3) `auth.login.failure` for account *U* |
| Stage 2 | `auth.login.success` for *U* within `window_minutes` (30) |
| Entity | username |
| Severity | high |
| Evidence | Whether the success came from an IP **different** from the failures |

A single typo followed by success (common in the baseline) does not fire.

## Incident grouping

**Rule:** two alerts are linked when they share an *entity key* and the gap between them
is ≤ `window_minutes` (120). Linked alerts form one incident. Source IPs inside
`shared_ips` (NAT, proxies, jump hosts) are not used as keys.

**Entity keys of an alert:** its own entity, plus the `source_ip` and `username` of every
related event. This is what lets a *username* alert (AUTH-002 about `deniz.kaya`) meet an
*IP* alert (CORR-001 about `192.0.2.77`): the login event in AUTH-002 came from that IP.

**Algorithm**
1. Build an index `entity key → alerts`, sorted by time.
2. Walk each key's alerts in order and link each one to the running "anchor" (the alert
   with the latest end time so far) when the gap is within the window.
3. Merge links with **union-find**, so grouping is transitive (A~B by IP, B~C by user
   ⇒ one incident).
4. Record a `CorrelationLink` only for merges that join two separate groups. The links
   therefore form a minimal spanning tree: an incident with *n* alerts has *n − 1*
   links, each a one-line explanation.

Complexity is O(n log n) in the number of alerts.

**Guarantees** (all tested)
- Every alert belongs to exactly one incident. An isolated alert forms its own
  single-alert incident.
- `incident_id` is a hash of the member alert IDs, so it is deterministic.
- Incident severity = the highest member alert severity. Risk *scoring* (Phase 6) is a
  separate, explainable step.

## Results on the synthetic week

| Scenario | Incident rules | Grouped by |
|---|---|---|
| S1 brute force | AUTH-001 | — |
| S2 password spraying | AUTH-003 | — |
| S3 denies → login | AUTH-002 + **CORR-001** | `source_ip=192.0.2.77` |
| S4 off-hours admin | ADMIN-001 + AUTH-002 | `username=admin.ops` (the jump-host IP is excluded, see below) |
| S5 web enumeration | RES-001 + FREQ-001 + Sigma web rule | `source_ip=203.0.113.99` |
| S6 unusual login time | AUTH-002 | — |
| S7 repeated 403s | ACCESS-001 | — |
| S8 failed RDP logons → success | AUTH-002 + **CORR-002** + Sigma RDP rule | `source_ip=203.0.113.77` |
| S9 SSH brute force → login → sudo | AUTH-001 + **CORR-002** + ADMIN-001 + Sigma `useradd` rule + two Sigma correlations | `source_ip=198.51.100.200`, `username=deploy` |

20 alerts (5 from Sigma rules and correlations) → 9 incidents, exactly one per injected scenario. Sigma alerts join
the incident of the activity they describe; they never form a competing incident.
(`tests/integration/test_correlation_scenarios.py`).

## Known limitations

- **Shared infrastructure must be declared.** A NAT gateway, proxy or admin jump host
  carries many users' activity under one IP, so two unrelated admins working through the
  same jump host would be grouped. List such networks under `correlation.shared_ips`.
  Addresses in them never link alerts, although alerts about them are still raised, and
  grouping can still happen through other entities such as the account. The sample
  configuration declares the jump host `10.20.5.9/32`. Undeclared shared IPs can still
  over-link.
- **Batch, not streaming.** Grouping runs over a complete alert set. A streaming system
  would maintain open incidents and attach new alerts incrementally.
- **Grouping is evidence of relatedness, not of intent.** The incident summary states
  this explicitly.
