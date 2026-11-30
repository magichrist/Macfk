# LogHunter — Unified Log Security Event Investigation

Read-only snapshot investigation of macOS Unified Log security events. LogHunter
collects authentication, login/logout, sudo, SSH, application execution,
launchd, TCC, XProtect/Gatekeeper, system extension, network, install,
configuration and crash events, with custom predicates and time-range
filtering.

## Purpose

Build a security event timeline from Unified Log entries and surface
suspicious patterns such as repeated authentication failures and unexpected
service activations.

## Collection source (read-only, snapshot)

| Source | Tool | What it captures |
|--------|------|------------------|
| Unified Log | `/usr/bin/log show --style ndjson --info --debug` | Log entries filtered by predicate, time range, process and subsystem |

LogHunter uses macOS ``log`` command-line tooling (the OSLogStore command-line
fallback per First.md §8.5). Collection is a **snapshot**, not continuous
telemetry: by default it reads the last 5 minutes and includes Debug-level
messages (which `log show` omits unless `--debug` is passed). A Debug-inclusive
15-minute window can exceed one million lines on a busy host; widening
`collection.last` may hit the runaway guard and is then reported as a
collection gap (`PARTIAL`), never as a clean success. No Endpoint
Security stream is consumed here. The exact window, log level, record count,
duration and any output-cap truncation are recorded in `statistics`, and a
truncated capture is reported as a collection gap — never as a clean success.

## Filtering

- Time range: ``--start`` / ``--end`` (UTC ISO-8601)
- Process predicate: substring match on process name
- Subsystem predicate: substring match on subsystem
- Event types: auth, sudo, ssh, exec, launchd, tcc_change, xprotect_event,
  gatekeeper_event, system_extension_event, network_event, install_activity,
  config_change, crash, login, logout
- Custom predicate: regex matched against the normalized message text
- Limit: cap on returned records

Filters are applied both to the live ``log show`` invocation and (for tests)
to synthetic fixture records in pure Python.

## Permissions

- Root: optional. Protected log archives may require elevated access; when
  unavailable, collection is reported as a gap and the module returns
  ``PARTIAL``.
- Full Disk Access: optional.

## Outputs

- Observations: ``log_event`` (shared ``Observation`` schema), whose
  attributes mirror the shared ``Event`` schema including
  ``process_identity`` with PID plus process start time (PID reuse).
- Findings: Python detections for repeated authentication failures, unexpected
  service activation, sudo, SSH, TCC changes, XProtect/Gatekeeper events,
  system extension events, crashes, and more.
- Evidence references: log source and event type per observation.

## Configuration

See `config.yaml`. Tunable values include detection enablement, auth-failure
threshold and window, known-good launchd labels, enabled event types, and
collection limits.

## Sample output

See `sample_output/`. All sample output is synthetic; nothing depends on a
live Mac.

## Limitations

- Snapshot only: not continuous telemetry and not a substitute for an
  Endpoint Security event stream. It does **not** collect every log on the
  host — the configured time window bounds collection, and entries older than
  the log retention policy are unavailable.
- Event types are inferred from native log fields (subsystem, process, message,
  level) with decisive action checks; routine access checks are kept as facts
  but are not reported as security findings.
- A native NSPredicate passed via `custom_predicate` is applied once by
  `log show` (not re-applied as a regex, which would discard the results).
- Relies on ``log`` tooling availability and log retention policy; older
  entries may have been rotated out.