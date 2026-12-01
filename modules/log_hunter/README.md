# LogHunter — rule-driven Unified Log investigation

Read-only snapshot investigation of macOS Unified Log entries. LogHunter
collects a bounded window, applies declarative suspicion rules, and **exports
only the records that matter** — the evidence behind a finding, not the
hundreds of thousands of routine log lines around it.

## Why the export is small

A Debug-inclusive 5-minute `log show` can produce 300k+ lines. Writing all of
them as observations used to create a ~650 MB `ModuleResult`. Now the pipeline
is:

```text
log show (bounded window, streamed ndjson)
        ↓
collect_logs — raw records, honest gaps/truncation
        ↓
rules/logs/*.yaml — event / threshold / sequence laws
        ↓
rule hits — the only records selected for export
        ↓
normalizer → observations → findings → ModuleResult
```

The raw line count, discarded noise, export mode, matched rule IDs and export
cap are all recorded in `statistics`. A quiet host exports almost nothing and
says why (`raw_records` high, `discarded_noise` high, no rule hits).

## Suspicion rules ("laws")

Rules live in `rules/logs/` as plain YAML and validate against the shared
`schemas/detection_rule.schema.json`. No executable code is loaded from them.
Semantics are data in `scope` and `conditions`.

| Kind | Meaning | Example |
|---|---|---|
| `event` | one hit per matching record | auth failure, TCC change, suspicious command |
| `threshold` | N records within a sliding window, grouped by fields | 5 auth failures for one user/process in 60 minutes |
| `sequence` | ordered stages within a window, grouped by user | failure followed by a successful login in 10 minutes |

Shipped laws cover:

- auth failures and repeated failure bursts (timeframed)
- failure → success sequences (timeframed)
- sudo and SSH activity, including off-hours use (UTC window)
- TCC policy changes, XProtect and Gatekeeper actions, system extension changes
- crashes, execution from `/tmp`, unexpected launchd service activation
- suspicious command patterns (download-and-pipe, encoded payload, security
  control disablement)

Conditions support `equals`, `not_equals`, `in`, `not_in`, `contains`,
`not_contains`, `matches` (regex) and `exists`, grouped with `all` / `any` /
`not`. Regex and substring matching are case-insensitive.

## Collection source (read-only, snapshot)

| Source | Tool | What it captures |
|---|---|---|
| Unified Log | `/usr/bin/log show --style ndjson --info --debug` | entries in the configured window, with optional process/subsystem/predicate filters |

Collection is a **snapshot**, not continuous telemetry. `collection.last`
defaults to `5m` and `collection.debug` to `true`; neither is unbounded. A
1M-line runaway guard reports a `PARTIAL` collection gap rather than a silent
truncation. Streamed ndjson keeps a cut tail from becoming a bogus record.

## Export modes

Set in `modules/log_hunter/config.yaml` under `export`:

| Mode | Exported records |
|---|---|
| `rule_matches` (default) | only records that fired a rule |
| `security_events` | every security-relevant event type plus rule hits |
| `all` | every collected record — the old verbose behaviour, explicitly opt-in |

`export.max_records` (default `5000`, `0` = no cap) bounds the result. If the
cap is hit, the module adds a warning and sets
`statistics.export_truncated: true`; no finding references an observation that
was capped out. If detection is disabled and mode is `rule_matches`, the module
falls back to `security_events` rather than exporting nothing silently.

## Configuration highlights

| Setting | Default | Effect |
|---|---|---|
| `detection.enabled` | `true` | master switch for rules and findings |
| `detection.rules_dir` | `null` | swap in a different rule directory |
| `detection.enabled_rule_ids` / `disabled_rule_ids` | `null` / `[]` | select or silence rules |
| `detection.auth_failure_threshold` / `..._window_minutes` | `5` / `60` | override the burst law |
| `detection.known_good_launchd_labels` | `["com.apple."]` | baseline for the launchd law |
| `detection.off_hours_start` / `..._end` | `22:00` / `06:00` | UTC window for the off-hours law |
| `detection.enabled_event_types` | `null` | restrict event-kind rules to a list |
| `collection.last` / `debug` / `timeout` | `5m` / `true` / `240` | collection scope |
| `export.mode` / `max_records` | `rule_matches` / `5000` | export policy and safety cap |

All module options can be overridden at runtime by callers of `module.run`.

## Outputs

- Observations: only exported records, `object_type="log_event"`, with
  `process_identity` (PID plus start time) and `user_identity` where known.
- Findings: one per rule hit, with the rule's severity/confidence, sliding
  window detail and the observation IDs that support it.
- Evidence references: log source and event type per exported observation.
- Statistics: raw/collected/exported counts, discarded noise, export mode,
  matched rule ids and hit counts, collection window, level, duration and
  truncation flags.
- Honest gaps and warnings: unreadable sources, timeouts and caps are reported;
  a clean result means the configured window was read successfully.

## Permissions

- Root: optional. Protected log archives may require elevated access; when
  unavailable, collection is reported as a gap and the module returns
  `PARTIAL`.
- Full Disk Access: optional.

## Sample output and tests

`sample_output/` holds a synthetic result. All tests use synthetic JSONL
fixtures and fake executors — nothing depends on the developer's Mac.

## Limitations

- Snapshot only: not continuous telemetry, not an Endpoint Security stream.
  It does not collect every log on the host; the configured window bounds it.
- Rule matching is a lead, not a verdict. A suspicious command pattern or an
  unusual service label still needs process and user context.
- Native NSPredicate passed as `custom_predicate` is applied once by
  `log show`; it is not re-applied as a regex (fixture replay does use regex).
- A rule's time window is evaluated in UTC. Busy hosts with very broad windows
  can still hit the collection line guard, which is reported as `PARTIAL`.
