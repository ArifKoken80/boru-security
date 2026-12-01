# Explainable Risk Scoring

Every incident receives a **risk score from 0 to 100** and a **priority**
(`low` / `medium` / `high` / `critical`). The score answers one practical question:
*which incident should an analyst look at first?*

> **What the score is not.** It is not a probability that an incident is malicious,
> and it has not been statistically validated. It is a transparent heuristic that
> combines indicators. Severity describes an alert; priority orders the work queue;
> only an investigation confirms an incident.

## Model

```
score = sum(weight_i * normalized_i)      weights sum to 100, normalized_i in [0, 1]
```

An additive model was chosen deliberately: every point in the score can be traced to
one factor, and a reviewer can recompute it by hand. Each factor reports:

| Field | Meaning |
|---|---|
| `name` | Factor name |
| `weight` | Maximum points the factor can contribute |
| `raw_value` | What was observed (e.g. `15` accounts, `["BORU-CORR-001"]`) |
| `normalized` | The observed value mapped to 0..1 |
| `points` | `weight * normalized` |
| `explanation` | One sentence a human can read |

The factor points always add up to the score (verified by tests).

## Factors

| Factor | Weight | Normalization | Rationale |
|---|---:|---|---|
| `severity` | 30 | info 0, low .25, medium .5, high .75, critical 1 (max alert severity) | The rule author's judgement of the pattern |
| `independent_signals` | 15 | 1 rule → 0, 2 → .5, ≥3 → 1 | Different rules agreeing on one entity corroborate each other |
| `affected_accounts` | 15 | (accounts − 1) / 9, capped at 1 | Breadth: one account vs. many |
| `sequence_evidence` | 10 | 1 if a `BORU-CORR-*` sequence alert is present | Ordered multi-stage behaviour is stronger evidence than any single stage |
| `privileged_activity` | 10 | 1 if account creation or privilege change is involved | Impact: privileged changes enable persistence |
| `activity_volume` | 10 | log10(events) / log10(200), capped | Log scale: 10 → 50 events matters, 1 000 → 1 040 does not |
| `off_hours` | 5 | Share of related events outside business hours | Weak signal on its own, so low weight |
| `external_source` | 5 | 1 if any source IP is outside `internal_networks` | Weak signal: insiders and compromised hosts are internal |

**Priority:** `medium` ≥ 20, `high` ≥ 40, `critical` ≥ 60.

## Results on the synthetic week

| Incident | Score | Priority | Main contributors |
|---|---:|---|---|
| S9 SSH brute force → login → sudo (`deploy`) | 80.1 | **critical** | critical-level Sigma correlation, six independent rules, sequence, privileged activity |
| S8 failed RDP logons → success (`selin.aydin`) | 61.2 | **critical** | severity, three independent rules (one Sigma), sequence |
| S3 denies → login (`192.0.2.77`) | 54.1 | high | severity, sequence, independent signals |
| S2 password spraying (`198.51.100.23`) | 48.3 | high | severity, 15 accounts |
| S4 off-hours admin (`admin.ops`) | 47.6 | high | severity, privileged activity, independent signals |
| S1 brute force (`svc.backup`) | 39.5 | medium | severity, volume, off-hours, external |
| S5 web enumeration (`203.0.113.99`) | 42.8 | high | severity, three independent rules (one Sigma), volume |
| S7 repeated 403s (`mert.aksoy`) | 21.1 | medium | severity, volume |
| S6 unusual login (`ece.demir`) | 20.0 | medium | severity, off-hours |

**Why does S1, a 40-attempt brute force, rank below S2 and S3?** One rule fired, one
account was targeted, no login succeeded, and the account was locked out: the control
worked. S3 shows the opposite: an IP was blocked *and then authenticated
successfully*, and two independent rules agree. This ordering is the intended
behaviour, and `tests/integration/test_scoring_scenarios.py` checks it.

Two incidents reach `critical`.

- **S9** is the one complete compromise chain in the sample: a brute force that succeeds,
  followed by privilege escalation and a new account from the same session. Six rules
  agree: three built-in rules, one Sigma rule and two Sigma correlations. One of the
  correlations has `critical` level, and the sequence and privileged-activity factors both
  apply. Each step on its own would be `medium` or `high`. Together they rank first in the
  work queue.
- **S8** (failed RDP logons, then success) crosses the `critical` threshold because a third
  rule, the Sigma RDP rule, corroborates the two built-in ones.

Independent corroboration raising priority is the intended effect of the
`independent_signals` factor. A new detection source makes existing evidence stronger; it does
not create a separate, competing incident.

## Tuning

All of these are set in the `scoring:` section of `config/rules.yaml`:

- `weights` (must define all eight factors, be non-negative and sum to 100)
- `priority_thresholds` (must be strictly increasing)
- `internal_networks`
- business hours (`business_start_hour`, `business_end_hour`, `utc_offset_hours`, `weekdays_only`)

Invalid configuration is rejected at startup.

## Limitations

- Weights are expert judgement chosen for this project, not values learned from
  labelled data. With labelled incident history they could be fitted (e.g. with
  logistic regression) while staying explainable.
- Factors are treated as independent and additive. Real risk can be multiplicative
  (an external IP *and* a privileged change is worse than the sum).
- The score is only as good as detection and correlation: a missed alert is a missed
  score.
