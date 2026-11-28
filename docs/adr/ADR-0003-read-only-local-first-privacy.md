# ADR-0003: Read-only, local-first, privacy-by-design

**Status:** Accepted
**Owner:** agent-00
**Date:** 2026-11-27

## Context

MacSOC is security-sensitive software itself (First.md §11, §12, §19). Modules
must not request elevation "simply because it is convenient," data must stay
local, and external lookups must be opt-in (First.md §12, §19).

## Decision

- All first-release modules are **read-only by default**: no automatic process
  termination, file deletion, quarantine, LaunchAgent/LaunchDaemon unloading,
  account disabling, firewall/permission modification, network filtering, or
  application blocking.
- Data is stored locally in SQLite; no automatic upload of logs or files.
- External threat-intelligence lookups are **opt-in, hash-only by default**;
  API credentials are stored in the macOS Keychain, never in the database
  (First.md §6.2).
- Secrets and tokens are redacted from displayed command output.
- Permission levels (0–3) are declared in manifests and enforced at runtime;
  unavailable data is reported as PARTIAL with an explicit collection gap,
  never as silent success.

## Alternatives considered

1. **Cloud-backed analysis** — rejected: violates local-first and privacy
   principles; automatic upload is prohibited.
2. **Automatic remediation** — rejected: destructive actions require a separate
   safety and authorization design (First.md §19); out of scope for the MVP.
3. **Storing credentials in SQLite** — rejected: prohibited by First.md §6.2.

## Consequences

- Positive: safe to run on production endpoints; analyst remains in control of
  any action; clear audit trail of local operations.
- Negative: detection is limited to local telemetry unless the analyst opts into
  external enrichment; response actions are a future phase.
