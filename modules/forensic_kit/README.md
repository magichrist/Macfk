# ForensicKit — Live-Response Triage and Forensic Evidence Collection

Read-only evidence collection for macOS incident investigation (First.md
Module 15). ForensicKit copies artifacts into an evidence store, hashes every
collected artifact with SHA-256, and never modifies originals. It produces a
chain-of-custody evidence manifest and can export an integrity-verified ZIP
investigation package.

## Purpose

Authorized live-response triage: collect the artifacts an investigator needs
early in an investigation, with explicit scope selection so sensitive data is
never collected by default.

## Collection profiles

| Profile | Contents | Authorization required |
|---------|----------|------------------------|
| `basic` (default) | System profile, process snapshot, file metadata for default locations | No |
| `standard` | basic + network snapshot, persistence (launchd) collection, Unified Log export, quarantine metadata | No |
| `forensic` | standard + FSEvents artifacts, app metadata, accounts, extensions | No |
| `forensic` (sensitive) | additionally TCC database, browser application inventory | **Yes** — `tcc` and `browser_artifacts` must be listed in `authorized_scopes` |

The default profile (`basic`) collects no browser history, cookies, credentials,
TCC data, or other sensitive artifacts. Anything not explicitly authorized is
reported as an explicit collection gap — never silently collected.

## Collection sources (read-only)

- System profile: `/usr/bin/sw_vers`, `/usr/bin/uname`, `/usr/sbin/sysctl`
- Process snapshot: `/bin/ps`
- Network snapshot: `/usr/sbin/netstat -an`
- Persistence: launchd plists in `/Library/LaunchAgents`, `/Library/LaunchDaemons`, `~/Library/LaunchAgents`
- Unified Log: `/usr/bin/log show --last 1h`
- FSEvents artifacts: `.fseventsd` markers on mounted volumes (metadata only — FSEvents is change notification, not complete file-access auditing)
- Quarantine metadata: `/usr/bin/xattr` on `~/Downloads` items
- App metadata: `Info.plist` under `/Applications` and `~/Applications`
- Accounts: `/usr/bin/dscl`, `/etc/passwd`
- Extensions: `/usr/bin/systemextensionsctl list`
- File metadata: SHA-256, size, mtime (UTC), mode, uid/gid for supplied paths
- TCC: TCC.db access tables (read-only SQLite, `mode=ro`) — authorized only
- Browser artifacts: browser application inventory only — never history, cookies, or credentials — authorized only

## Output

- Standardized `Observation` records and registered `Evidence` (SHA-256, UTC
  timestamps, collection method, tool version).
- `EvidenceManifest` — chain-of-custody document with collection gaps and
  evidence inventory (`modules/forensic_kit/sample_output/manifest.json` has a
  synthetic example).
- Optional ZIP investigation package with content-addressed, SHA-256
  deduplicated evidence and per-item integrity verification
  (`VERIFIED` / `TAMPERED` / `MISSING`).

## Permissions

Root and Full Disk Access are optional. Without them, protected paths are
reported as collection gaps and the module reports `PARTIAL` rather than
pretending full coverage.

## Important limitations

- Read-only by default: nothing is blocked, killed, ejected, or modified.
- No memory acquisition in the first release.
- Original artifacts are never altered; copies are hashed at collection time.
- Collection failures and permission limitations are recorded, never hidden.

## Sample output

See `modules/forensic_kit/sample_output/` for a fully synthetic evidence
manifest and collected artifact. No live Mac data is used.
