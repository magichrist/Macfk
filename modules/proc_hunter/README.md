# ProcHunter

Process enumeration and suspicious process investigation (First.md Module 02).

## What it collects

- Full process inventory via `/bin/ps`: PID, PPID, UID, GID, user/group,
  executable path, command-line arguments, start time, CPU and memory
- Process tree (parent PID resolved to parent process)
- Per-executable code signing (Team ID, signing identifier, authorities),
  notarization (`spctl`), and SHA-256 hash

## Permissions

- Root: **optional**. Other users' process metadata may need it.
- Full Disk Access: **optional**.
- Missing access → `PARTIAL` status with an explicit `collection_gap`, never
  silent success.
- Read-only: no process is killed or modified.

## Detection rules (`rules/process/`)

| Rule | Meaning |
|------|---------|
| MAC-PROC-001 | Shell or script interpreter launched by a Microsoft Office application |
| MAC-PROC-002 | Unsigned executable running from a temporary/user-writable directory |
| MAC-PROC-003 | Process impersonating an Apple component (Apple-like name, not Apple-signed) |
| MAC-PROC-004 | Privileged (root) process executing from a user directory |
| MAC-PROC-005 | Script interpreter launched by an unexpected parent process |
| MAC-PROC-006 | Ad-hoc signed process |

Unsigned or ad-hoc code is never treated as malware by itself; every rule
carries false-positive notes and recommended actions.

## Sample output

See `sample_output.json` for a representative (truncated) `ModuleResult`.
Observations use `object_type: process` with `attributes.process.*`,
`attributes.parent.*`, `attributes.executable.*`, and
`attributes.code_signing.*` so detection rules can evaluate dotted fields.

## Tests

`python -m pytest modules/proc_hunter/tests -q` — 35 tests, synthetic
fixtures only (ps output, codesign/spctl output, missing-executables list).
Nothing depends on the developer's live Mac.

## Limitations

- `ps` snapshot is point-in-time, not continuous surveillance.
- Start time is derived from `etimes`, so it shifts between collection runs.
- Code signing/notarization are collected per unique executable to bound
  subprocess cost.
