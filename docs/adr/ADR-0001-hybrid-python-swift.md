# ADR-0001: Hybrid Python + Swift architecture

**Status:** Accepted
**Owner:** agent-00
**Date:** 2026-11-27

## Context

MacSOC needs macOS-native capabilities (code-signing validation via the Security
framework, Endpoint Security events, Unified Log access) that are not reliably
available from Python through ordinary shell commands. At the same time,
orchestration, detection rules, normalization, reporting, TUI, and integration
logic are much faster and safer to build in Python (First.md §5.1,
§14 Phase 0).

## Decision

Use a hybrid architecture:

- **Python** owns orchestration, module management, detection, parsing,
  reporting, and integration.
- **Swift** owns native macOS APIs and system extensions where necessary
  (Endpoint Security, Network Extension, OSLogStore, Security framework code
  signing).

Python and Swift components communicate through local event delivery (structured
JSON, e.g. over stdio/localhost); Swift code never implements detection or
reporting logic.

## Alternatives considered

1. **All-Python with shell/parsing fallback** — rejected: parsing `codesign`
   output is fragile (First.md §8.2: "Do not rely exclusively on parsing
   human-readable codesign output"), and Endpoint Security requires a properly
   entitled native system extension that cannot be driven from Python alone.
2. **All-Swift** — rejected: slower iteration for rules/reporting/TUI, and the
   Python ecosystem (Pydantic, YAML rules, Textual, pytest) fits the shared
   services better.
3. **Python + Swift via a heavy RPC bridge** — rejected: adds operational
   complexity; local event delivery is sufficient for the MVP.

## Consequences

- Positive: clear language boundary; macOS-native capabilities where required;
  fast Python iteration for rules and reporting.
- Negative: two toolchains to package/sign; extra documentation for the native
  track; cross-language event schema must stay stable.
- The native Swift track is separate and **must not block the Python-only MVP**
  (see ADR-0004 and docs/architecture/native-feasibility.md).
