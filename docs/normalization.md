# Event Normalization

Normalization converts source-specific records into one common model,
`NormalizedEvent` (`src/boru/models/event.py`). Detection, correlation and scoring
are written against this model only. They never read raw source fields.

```
RawRecord (source-specific) ──► MAPPERS[source] ──► NormalizedEvent
                                     │
                                     └─ MappingError ──► issue (invalid_field_value)
```

## The model

| Field | Type | Notes |
|---|---|---|
| `event_id` | str | `evt_` + SHA-256(source + content fingerprint)[:24]. Deterministic. |
| `timestamp` | aware datetime | Always UTC. |
| `source` | str | `auth`, `firewall`, `web`, `windows`, `syslog` |
| `event_type` | `EventType` | Dotted taxonomy, e.g. `auth.login.failure` |
| `category` | `EventCategory` | Derived from `event_type` (computed, cannot disagree with it) |
| `outcome` | `success` / `failure` / `unknown` | |
| `severity` | `info` … `critical` | Event-level only (see below) |
| `source_ip`, `destination_ip` | str or null | Validated and canonicalised with `ipaddress` |
| `source_port`, `destination_port` | int or null | 0–65535 |
| `protocol` | str or null | Upper case |
| `username` | str or null | The actor. Lower-cased. |
| `target_username` | str or null | The account acted upon (admin actions) |
| `hostname` | str or null | |
| `resource` | str or null | What was accessed: URL path, `ip:port/proto`, or host |
| `description` | str | Human-readable one-liner |
| `raw_event` | dict | Original record, unchanged |
| `metadata` | dict | Source-specific extras (HTTP method, rule ID, failure reason …) |
| `provenance` | object | Source file, line/item, fingerprint, `timezone_assumed` |

## Design decisions

**1. A small, fixed core plus `metadata`.**
Fields that rules need across sources (IP, user, type, outcome, resource) are
first-class and typed. Everything else goes to `metadata`. This keeps the model
stable as sources are added. ECS and OCSF follow the same idea at a much larger scale.

**2. Dotted event-type taxonomy.**
`<category>.<object>.<action>` makes rules readable (`event_type == AUTH_LOGIN_FAILURE`)
and allows prefix queries (`auth.*`). The category is *computed* from the type, so
the two can never be inconsistent.

**3. Unknown is kept, invalid is reported.**
- A well-formed value BÖRÜ does not recognise (a new auth action) is mapped to
  `EventType.UNKNOWN`, and the original value is stored in
  `metadata.unmapped_action`. New log content is never lost.
- A value that is present but cannot be valid (port `"abc"`, IP `999.1.1.1`,
  HTTP status `700`) raises `MappingError` and becomes an `invalid_field_value`
  issue with its file and line.

**4. Canonical values.**
- Usernames are lower-cased because most directories compare them case-insensitively.
  Without this, `Admin` and `admin` would evade a per-user threshold.
- `"-"`, `""`, `"n/a"`, `"null"` and `"none"` become `null` (`-` is the web-log
  convention for "no user").
- IP addresses are re-serialised by `ipaddress`, so different spellings of the
  same address compare equal.
- The URL query string is removed from `resource` (the full URL stays in
  `metadata.url`), so `/reports?q=1` and `/reports?q=2` count as one resource.

**5. Deterministic event IDs.**
Re-processing the same log line always yields the same `event_id`. This makes
ingestion idempotent and lets the pipeline detect the same event arriving from two
different files.

**6. Event severity ≠ alert severity.**
A single failed login is `low`. Forty of them in five minutes is a *detection*
(Phase 4) with its own severity. Event severity is a conservative per-event default
(`DEFAULT_EVENT_SEVERITY`) and is never used on its own to call something malicious.

**7. Provenance on every event.**
Any alert can be traced back to the exact file and line it came from. This is
essential for an analyst who needs to verify evidence.

## Source mappings

| Source | Raw field → normalized |
|---|---|
| auth | `action` + `outcome` → `event_type`; `user` → `username`; `target_user` → `target_username`; `src_ip` → `source_ip`; `host` → `hostname`, `resource`; `detail` → `metadata.reason` |
| firewall | `ALLOW/ACCEPT/PERMIT` → `network.connection.allowed`; `DENY/DROP/REJECT/BLOCK` → `network.connection.denied`; `resource` = `dst_ip:dst_port/PROTO`; `rule_id` → `metadata` |
| windows | Event ID → type: 4624/4625 logon success/failure, 4634/4647 logoff, 4740 lockout, 4720/4738/4724 user created/modified/password reset, 4728/4732/4756 added to security group → `admin.privilege.change`. `TargetUserName` → `username` (or `target_username` for admin events, where `SubjectUserName` is the actor); `MemberName` distinguished names are reduced to the account name; 4625 `SubStatus` NTSTATUS codes → readable `metadata.reason`; `LogonType` → `metadata.logon_type` (`network`, `remote_interactive`, …) |
| syslog | Text lines in rsyslog's high-precision format (ISO 8601 timestamp with offset, so no year or time-zone guessing). `sshd`: `Accepted …` → login success, `Failed … for [invalid user] X` → login failure (reason `invalid password` / `unknown user`), `session closed` / `Disconnected` → logout. `sudo`: `usermod -aG <group> X` / `gpasswd -a` → `admin.privilege.change` (reason `added to group: …`), `useradd` / `adduser` → `admin.user.created`, `passwd X` → `admin.password.reset`. Other lines, such as `Invalid user …` notices and routine sudo commands, are kept as `unknown` with the original message. |
| web | `status` <400 → success, 401/403 → forbidden, 404 → not_found, other → error; `client_ip` → `source_ip`; `path` (without query) → `resource` |

## Adding a new source

The Windows source was added exactly this way: one `SourceSpec`, one mapper, mapper tests.
No detection, correlation or scoring code changed, and the existing rules detect the new
RDP scenario (S8) from Windows events alone.


1. Add a `SourceSpec` in `ingestion/sources.py` (format, timestamp field, required fields).
2. Write `map_<source>(record) -> NormalizedEvent` in `normalization/mappers.py`
   and register it in `MAPPERS`.
3. Add unit tests for the mapping and for its invalid values.

No detection, correlation or storage code changes are needed.
