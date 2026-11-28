# ADR-0004: Snapshot collection first; native telemetry as a separate track

**Status:** Accepted
**Owner:** agent-00
**Date:** 2026-11-27

## Context

Continuous telemetry (Endpoint Security events, Network Extension flows,
FSEvents monitoring) requires native Swift components, dedicated entitlements,
signing, and user/MDM approval workflows (First.md §8). Those cannot block the
initial Python-only MVP.

## Decision

Start with **snapshot-based collection** in Python (appropriate macOS
interfaces and built-in utilities, argument arrays, timeouts, output caps,
exit-code preservation). Native Endpoint Security and Network Extension work is
a separate development track (Phase 4), notification-only in its first release,
with no blocking or authorization behavior.

## Alternatives considered

1. **Endpoint Security first** — rejected: entitlement, signing, and approval
   work would block the Python MVP and all module agents.
2. **No native components ever** — rejected: limits telemetry and codesign
   validation; native track is deferred, not cancelled.

## Consequences

- Positive: module agents can build and test snapshot modules immediately;
  native work proceeds independently (agent-09).
- Negative: snapshot socket enumeration is not continuous surveillance
  (First.md §3 Module 03 limitation); FSEvents is not complete file-access
  auditing; these limitations are documented in module docs and
  docs/architecture/native-feasibility.md.
