# MacSOC Threat Model

**Source:** docs/First.md §12 (Data security and privacy)
**Owner:** agent-00 (architecture); linked test areas owned by agent-10 (QA/Security Engineering)
**Date:** 2026-11-27

MacSOC is security-sensitive software. Every threat below has a mitigation
owner and a linked test area owned by agent-10. Tests for threat mitigations
use synthetic fixtures — never the developer's live Mac.

| # | Threat | Mitigation | Mitigation owner | Linked test area (agent-10) |
|---|---|---|---|---|
| 1 | Malicious local files | Read-only scanning; file size caps; sandboxed parsing; no automatic execution of matched files | agent-03 / agent-05 modules | tests/security/ (malformed input) |
| 2 | Malformed plist data | Defensive plist parsing; tolerance of missing/truncated keys; no crashes on malformed input | agent-03 (persistence), agent-06 (profiles) | tests/security/ (invalid plist structures) |
| 3 | Malformed Mach-O files | Defensive Mach-O parsing; size limits; malformed binary fixtures | agent-04 / agent-05 | tests/security/ (Mach-O handling) |
| 4 | Malicious YARA inputs | YARA rules loaded from trusted repo paths only; scan timeouts and output caps; rules never executable | agent-05 | tests/integration/ (YARA rule failures) |
| 5 | Corrupted database files | SQLite integrity checks; WAL; migrations; backup/restore; integrity validation on open | agent-01 (storage) | tests/security/ (database corruption) |
| 6 | Malicious module manifests | Manifest validation against frozen schema; id pattern check; untrusted manifests rejected before loading | agent-00 (contracts), agent-01 (module manager) | tests/security/ (untrusted manifests) |
| 7 | Untrusted third-party integrations | Detect tool presence; verify version; optional integration only; never silently execute downloaded binaries; document source/limitations | agent-01 (integrations) | tests/integration/ (external service failure) |
| 8 | Command injection | Argument arrays only; never shell=True; executable path validation; timeout and output cap; secret redaction | agent-01 (execution) | tests/security/ (command injection) |
| 9 | Symlink attacks | Path canonicalization; symlink checks before reading evidence; no following symlinks outside collection roots | agent-03 / agent-08 | tests/security/ (symlink traversal) |
| 10 | Race conditions | Atomic writes where possible; bounded queues; transactional DB writes; cancellation support | agent-01 (execution/storage) | tests/security/ (timeouts, race conditions) |
| 11 | Evidence tampering | SHA-256 hashing at collection; integrity_status; read-only collected store; integrity verification on export | agent-08 (evidence) | tests/security/ (evidence integrity) |
| 12 | Privileged helper compromise | Minimal privilege (Level 0–3); no persistent root services in MVP; helper code reviewed; failure does not destabilize the host | agent-00 / agent-01 | tests/permissions/ (privilege-boundary violations) |

## General controls

- No passwords, tokens, cookies, or auth secrets in the database (Keychain only).
- All subprocess execution uses argument arrays with timeouts and output caps.
- Collection failures are recorded; modules never crash the workbench.
- Third-party module code is treated as executable code, never trusted by installation location.
