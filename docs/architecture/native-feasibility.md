# Native macOS integration feasibility

**Source:** docs/First.md §8, §14 Phase 0
**Owner:** agent-00 (research); agent-09 implements the native track
**Date:** 2026-11-27

## Conclusion

Native macOS integrations are **feasible but a separate engineering track**.
Native work must not block the Python-only MVP (ADR-0004).

## 1. Endpoint Security

- **Requirement:** dedicated Endpoint Security entitlement (`com.apple.developer.endpoint-security.client`), proper signing, System Extension packaging, and user/MDM approval workflow.
- **Mode:** notification-only in the first native release — no blocking or authorization decisions.
- **Risks to document:** event loss under queue pressure, buffer/backpressure handling, resource usage (CPU/RAM/disk), failure recovery, uninstall restores previous state, extension failure must not destabilize macOS.
- **Telemetry delivered to Python:** process execution, file, mount, and authentication-related events, normalized locally.

## 2. Network Extension

Continuous network inspection (DNS proxy, content filtering, network flow
visibility, connection policy) is a separate independent project. Snapshot-based
NetHunter must not be described as continuous network surveillance
(First.md §3 Module 03 limitation). The exact telemetry, entitlements,
installation workflow, and performance impact must be demonstrated first.

## 3. Unified Logging (OSLogStore)

Use OSLogStore where appropriate with time-range queries, process/subsystem
predicates, event export, and privacy-aware field handling. macOS command-line
tooling (`log show`) is an acceptable fallback. Permission and retention
explanations must be provided.

## 4. FSEvents

FSEvents is directory-hierarchy change notification, not a complete record of
every file access or modification. FSEvents-based monitoring must not be
described as complete file-access auditing; Endpoint Security is required for
operation-level file telemetry (First.md §8 Module 08 limitation).

## 5. Security framework code signing

Use Apple's Security framework for code-signing validation (signature metadata,
signing identity, Team ID, certificate information). Do not rely exclusively on
parsing human-readable `codesign` output.

## 6. Constraint

All native work is a **separate track** that must not block the Python MVP.
Snapshot collection, Python modules, detection rules, reporting, and the TUI
must be complete and testable without any native component installed.
