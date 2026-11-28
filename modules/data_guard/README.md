# DataGuard — Behavioral Monitoring for Ransomware-like Activity and Exfiltration

Read-only behavioral monitoring for macOS (First.md Module 14). DataGuard
observes file and network events and raises hypotheses — never confirmed
ransomware or confirmed exfiltration. It never blocks, kills, ejects, or
modifies anything on the host.

## Purpose

Detect ransomware-like behavior and possible data-exfiltration indicators so a
human investigator can prioritize: rapid file modification, unusual renaming,
encryption-extension rotation, mass deletion, archive creation, large outbound
transfers, backup-configuration changes, Time Machine and external-storage
activity, sensitive-directory access, and unusual process-to-file
relationships.

## Detection indicators (T-08-04)

- Rapid file modification (per-process rate)
- Unusual file renaming, including extension rotation
- Suspected encryption indicators (ransomware-known target extensions)
- Mass file deletion
- Archive creation (possible staging before exfiltration)
- Large outbound network transfers
- Backup configuration / Time Machine changes
- External storage connection events
- Sensitive-directory access telemetry
- Process<->file relationships for every event

Event streams are parsed from synthetic events in tests and from the native
Endpoint Security/FSEvents bridge in production; collectors are pure functions
bounded by the event list supplied to them.

## Monitoring lifecycle (T-08-06)

`FSEventsMonitor` owns a bounded asyncio queue and a single dispatch loop:

- `start()` / `stop()` are clean and idempotent; restarting after stop works.
- A full queue drops events and **reports the loss** (count + recent loss
  events) instead of growing memory without bound.
- `stop()` drains the queue then ends the dispatch loop — no leaked tasks.
- Handlers are isolated: one failing handler never kills the monitor.

## Detections (T-08-05)

Per-process file-modification baselines with absolute and baseline-relative
anomaly thresholds, file<->network correlation (archive + outbound transfer in
one window), and declarative, versioned rules in `rules/ransomware/` (MAC-RANSOM
001-006). All findings are explicitly worded as ``suspicious behavior``
hypotheses — never ``confirmed ransomware`` or ``confirmed exfiltration`` — and
carry severity/confidence as separate dimensions.

Authorized bulk processes (`cp`, `rsync`, `ditto`, `tmutil`, `backupd`, `mds`,
`mdworker`, `TrustedInstaller`) and Apple system paths are excluded from
rate-based findings to limit false positives.

## Permissions

Root and Full Disk Access are optional; without them some file activity is not
visible and that is reported as a collection gap.

## Important limitation

FSEvents is directory-hierarchy change notification, **not** a complete record
of every file access or modification operation. It must not be described as
complete file-access auditing; operation-level telemetry requires Endpoint
Security or another suitable source (First.md §8.6).

## Tests

`modules/data_guard/tests/` covers collectors, the detector, the monitoring
lifecycle, and module execution with synthetic fixtures only — nothing depends
on the developer's live Mac.
