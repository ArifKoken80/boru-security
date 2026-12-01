# Synthetic sample data

**Every record in this directory is synthetic.** No real users, hosts, organisations or logs.

Regenerate (deterministic, byte-identical for the same seed):

```bash
uv run boru generate-samples --seed 42
```

| File | Source | Format | Timestamp style |
|---|---|---|---|
| `auth.jsonl` | `auth` | JSON Lines | ISO 8601, UTC (`Z`) |
| `firewall.csv` | `firewall` | CSV | naive `YYYY-MM-DD HH:MM:SS` (device clock is UTC; BÖRÜ flags the assumption) |
| `web_access.json` | `web` | JSON object with `events` array | ISO 8601 with `+03:00` offset (local time) |
| `linux_auth.log` | `syslog` | Text, rsyslog high-precision format (`program[pid]: message`) | ISO 8601 with microseconds and offset |
| `windows_security.jsonl` | `windows` | JSON Lines, Windows Security log (`EventID`, `EventData`) | ISO 8601 UTC with milliseconds |
| `auth_invalid.jsonl` | `auth` | JSON Lines | deliberately broken records for validation demos |
| `scenarios.json` | — | JSON | ground truth for tests, **not** read by the detection engine |

The five sources deliberately use different field names and timestamp conventions,
just like real log sources do. Normalization (Phase 3) maps them to one event model.

## Address plan

- Internal: `10.20.0.0/16` (RFC 1918 private space)
- External: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737 documentation
  ranges, never routed on the Internet)

## Injected scenarios (week of 2026-11-23, UTC)

| ID | Scenario | Actor |
|---|---|---|
| S1 | Brute force against one account, lockout after 10 failures | 203.0.113.45 → `svc.backup` |
| S2 | Password spraying across 15 accounts | 198.51.100.23 |
| S3 | Firewall denies followed by a successful login | 192.0.2.77 → `deniz.kaya` |
| S4 | Off-hours admin: account created + added to privileged group | `admin.ops` |
| S5 | Web path enumeration (60 distinct paths, 403/404) | 203.0.113.99 |
| S6 | Login at ~03:00 by a user who normally logs in 08:30–09:30 | `ece.demir` |
| S7 | 25 HTTP 403s on admin pages by a regular user | `mert.aksoy` |
| S8 | 6 failed RDP logons (4625) then a successful one (4624), Windows log only | 203.0.113.77 → `selin.aydin` |
| S9 | 12 failed SSH passwords, a successful login, then `sudo usermod -aG sudo` and `useradd` (Saturday night), Linux syslog only | 198.51.100.200 → `deploy` |

Baseline noise is also included: occasional password typos, a nightly service-account
login at 01:00, routine admin work during office hours, and scattered perimeter denies.
The Windows log mirrors the baseline logons, logoffs and admin actions as a domain controller
would see them (a separate random stream keeps the other files unchanged).
These are the kinds of benign events that a good detection rule must *not* alert on.
