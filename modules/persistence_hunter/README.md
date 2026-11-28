# PersistenceHunter

Read-only investigation of macOS persistence mechanisms (First.md Module 05).

## What it collects

- LaunchAgents and LaunchDaemons across the **system**, **gui**, and **user**
  launchd domains (property lists under `/Library/LaunchDaemons`,
  `/System/Library/LaunchDaemons`, `/System/Library/LaunchAgents`,
  `~/Library/LaunchAgents`)
- Loaded-job state from `launchctl list` (configured vs loaded vs running)
- Cron and `at` jobs
- User login items
- Shell startup files (`/etc/profile`, `~/.zshrc`, etc.)
- System extensions (`systemextensionsctl`)
- Configuration profiles (`profiles`)
- Running processes matched to persistence executables

For every item the collector records: domain, label, source path, the
**configured executable** (Program or first ProgramArgument — never every
argument), executable existence and SHA-256, code signing (Team ID, signing
identifier, notarization), file ownership/permissions, and launchd keys.

## Permissions

- Root: **optional**. System domains and protected plists need it.
- Full Disk Access: **optional**. Needed for some user domains.
- Missing access → `PARTIAL` status with an explicit `collection_gap`, never
  silent success.
- Read-only: nothing is unloaded, modified, or deleted.

## Detection rules (`rules/persistence/`)

| Rule | Meaning |
|------|---------|
| MAC-PERSIST-001 | Enabled persistence item references an executable in `/tmp` or per-user temp folders |
| MAC-PERSIST-002 | Enabled persistence item references a missing executable |
| MAC-PERSIST-003 | Persistence file is world-writable |
| MAC-PERSIST-004 | System-domain persistence item not owned by root |
| MAC-PERSIST-005 | Enabled persistence item references an unsigned executable |
| MAC-PERSIST-006 | Duplicate persistence label within the same launchd domain |

Unsigned is never treated as malware by itself; every rule carries
false-positive notes and recommended actions.

## Sample output

See `sample_output.json` for a representative (truncated) `ModuleResult`.
The module emits standardized `Observation` objects (`object_type:
persistence_item`), evidence-backed `Finding` objects from rule evaluation,
and hash-reference `Evidence` for collected property lists.

## Tests

`python -m pytest modules/persistence_hunter/tests -q` — 50 tests, synthetic
fixtures only (plists, codesign/spctl output, launchctl list, crontab, at
jobs, login items, shell startup, system extensions, profiles, ps output).
Nothing depends on the developer's live Mac.

## Limitations

- Snapshot only: shows configured/loaded/running state at collection time,
  not historical changes.
- Launchd `disabled`/`condition` heuristics are best-effort.
- Code signing and notarization fall back to `codespect`/`spctl` fixture text
  in tests; on a live Mac they invoke the system binaries.
