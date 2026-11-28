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
| Unified Log | `/usr/bin/log show --style json` | Log entries filtered by predicate, time range, process and subsystem |

LogHunter uses macOS ``log`` command-line tooling (the OSLogStore command-line
fallback per First.md §8.5). Collection is a **snapshot**, not continuous
telemetry. No Endpoint Security stream is consumed here.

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
  Endpoint Security event stream.
- Relies on ``log`` tooling availability and log retention policy; older
  entries may have been rotated out.