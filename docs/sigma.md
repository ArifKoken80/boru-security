# Sigma Rules

[Sigma](https://sigmahq.io) is the open, vendor-neutral format SOC teams use to write and share
detection rules. BÖRÜ runs a practical subset of Sigma directly on its normalized events.
Sigma alerts behave exactly like built-in alerts: they are correlated into incidents, they
contribute to the risk score, they are stored, and they appear in the dashboard and in reports.

```yaml
# rules/sigma/win_rdp_repeated_logon_failures.yml
title: Repeated failed RDP logons from one address
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4625
    LogonType: 10
  timeframe: 10m
  condition: selection | count() by IpAddress > 5
level: high
```

## Using it

```bash
uv run boru sigma list                 # loaded rules, and skipped rules with the reason
uv run boru sigma test my_rule.yml     # run one rule against the sample data
uv run boru analyze                    # Sigma rules run with the built-in rules
```

Rule folders are configured in `config/rules.yaml`:

```yaml
sigma:
  enabled: true
  paths:
    - rules/sigma            # relative to the project, or absolute
```

Four original rules ship in [`rules/sigma/`](../rules/sigma/). Each targets one of the
synthetic scenarios:

| Rule | Logsource | Sigma features used | Fires on |
|---|---|---|---|
| Repeated failed RDP logons | `windows / security` | aggregation `count() by IpAddress > 5`, `timeframe` | S8 |
| User added to a privileged group via sudo | `linux / sudo` | `all of selection_*`, `contains`, `re` | S9 |
| Local account created via sudo | `linux / sudo` | value list (OR) | S9 |
| Requests for sensitive files | `category: webserver` | W3C field names, `not filter_*` | S5 |

None of them fires on the benign baseline. The scenario tests check this.

## Supported

| Area | Supported |
|---|---|
| Detection | Named selections: a map is AND over its fields; a list of maps is OR over the maps |
| Values | Strings, numbers, `null` (field absent); a list of values is OR |
| Wildcards | `*` and `?`, with `\*` / `\?` escapes; matching is case-insensitive |
| Modifiers | `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `gt`, `gte`, `lt`, `lte` |
| Condition | `and`, `or`, `not`, parentheses, `1 of x*`, `all of x*`, `1 of them`, `all of them` (`them` excludes `_name` selections) |
| Aggregation | `\| count() [by Field] > N` / `>= N` and `\| count(Field) by Field > N` (distinct values), together with `timeframe` (`s`, `m`, `h`, `d`) |
| Metadata | `title`, `id`, `description`, `level` (→ severity), `tags` (`attack.tXXXX` → ATT&CK IDs), `falsepositives` (→ investigation advice) |

## Not supported, and skipped visibly

A rule that uses anything below is **not loaded**. It appears in `boru sigma list` as
`skipped <file>: <reason>`, and a warning is logged. It is never silently ignored.

- `keywords` (full-text) searches
- Sigma v2 **correlation** rules (`correlation:`), `near`
- other modifiers (`base64`, `base64offset`, `utf16le`, `windash`, `expand`, …)
- several conditions in one rule
- log sources BÖRÜ has no data for (for example `product: macos`, `category: process_creation`)

## How fields are resolved

Every event is flattened into a case-insensitive document. Sigma field names are looked up in
this order:

1. **normalized fields**: `username`, `source_ip`, `destination_port`, `event_type`, `hostname`, …
2. **metadata**: `program`, `command`, `logon_type`, `http_status`, …
3. **the raw record**, including nested objects. Windows rules can therefore use `EventID`,
   `TargetUserName`, `IpAddress` and `LogonType` exactly as Sigma rules write them.
4. **W3C aliases** for web logs, as SigmaHQ's webserver rules use them: `cs-uri-stem`,
   `cs-uri-query`, `cs-method`, `sc-status`, `c-ip`, `cs-user-agent`, `cs-username`.

## Logsource mapping

| Sigma `logsource` | BÖRÜ source |
|---|---|
| `product: windows` (service empty or `security`) | `windows` |
| `product: linux` (service empty, `auth` or `syslog`) | `syslog` |
| `product: linux`, `service: sshd` or `sudo` | `syslog`, only lines from that program |
| `category: firewall` | `firewall` |
| `category: webserver` or `proxy` | `web` |
| `product: boru`, `service: <source>` | that source (for BÖRÜ-specific rules) |

## How alerts are produced

- **Rules without aggregation:** matching events are grouped by entity (the account if
  known, otherwise the source IP). Events less than 60 minutes apart form one burst, and each
  burst produces **one** alert. This stops a broad rule from flooding the queue with one alert
  per log line.
- **Rules with aggregation:** events are grouped by the `by` field. A burst alerts when the
  count (or the distinct count, for `count(Field)`) passes the threshold within `timeframe`.
  The alert entity is the `by` value: an IP if it parses as one, otherwise an account.

Rule IDs are `SIGMA-` followed by 8 hex characters of a hash of the Sigma `id`, so they are
stable across runs. Sigma rules are stored in the rule catalogue with kind `sigma`.

## Using SigmaHQ rules

Download rules from [SigmaHQ](https://github.com/SigmaHQ/sigma) into a folder, add it to
`sigma.paths`, and run `boru sigma list` to see which rules apply to your log sources and
which are skipped, and why. Most SigmaHQ rules target endpoint telemetry (process creation,
registry, Sysmon) that BÖRÜ does not ingest. Those are reported as skipped instead of
producing false confidence.

## Security note

Sigma rules are trusted configuration. The `re` modifier compiles regular expressions from the
rule file, so only load rules from sources you trust.
