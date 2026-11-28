# FileHunter

Snapshot-based suspicious filesystem activity and integrity investigation
(First.md Module 08). Read-only: files are never modified, quarantined, or
deleted.

## Purpose

Profile a snapshot of the filesystem so an analyst can spot newly appeared or
changed executables, hidden executables, suspicious locations, permission
anomalies, broken bundles, and baseline drift — without treating every
unusual file as malware.

## Features

- Recently created executables (configurable recency window)
- Recently modified files
- Hidden executable discovery
- Suspicious filesystem paths (configurable, e.g. `/tmp`, LaunchAgents dirs)
- File permission inspection (world-writable, setuid, setgid)
- Ownership inspection (UID/GID plus resolved owner/group names)
- Symbolic-link analysis (symlinks are never followed)
- Mach-O identification (32-bit, 64-bit, universal)
- Script discovery (shebang)
- Application bundle integrity (Info.plist + declared executable)
- Quarantine attribute inspection (`xattr` / `mdls`, read-only)
- SHA-256 hashing
- Baseline comparison hook (new / changed / deleted since snapshot)

## Permissions

| Permission | Level | Reason |
|------------|-------|--------|
| root | optional | Needed to read protected system directories |
| full_disk_access | optional | Needed to read files in protected user folders |

Both are optional. Without them, protected paths are reported as collection
gaps and the module reports `PARTIAL` rather than failing.

## Detection rules

Declarative YAML rules live under `rules/filesystem/`. Every rule has at
least one regression fixture under `modules/file_hunter/tests/fixtures/`.
Rules never suppress findings by name prefix, and never treat an unsigned or
unknown file as malware by itself.

## Sample output

```json
{
  "module_id": "file_hunter",
  "status": "SUCCESS",
  "statistics": {
    "items_collected": 42,
    "items_hashed": 42,
    "findings": 2
  },
  "findings": [
    {
      "rule_id": "MAC-FILE-EXECUTABLE-IN-TEMP-001",
      "severity": "MEDIUM",
      "confidence": "MEDIUM",
      "title": "Executable file in a temporary directory",
      "explanation": "..."
    }
  ],
  "collection_gaps": []
}
```

## Limitations

- Snapshot-based: no continuous file monitoring. FSEvents is a
  directory-hierarchy change notification mechanism, not a complete record of
  every file access or modification; use Endpoint Security events when
  operation-level file telemetry is required (First.md Module 08 limitation).
- Symlinks are recorded but never traversed.
- Oversized files (> 50 MiB by default) are skipped and recorded.
- External reputation lookups are not performed by this module (agent-07
  owns threat-intel; hash-only, opt-in).
- No quarantine, deletion, or any other system modification.
