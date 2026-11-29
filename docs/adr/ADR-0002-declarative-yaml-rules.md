# ADR-0002: Declarative, versioned YAML detection rules

**Status:** Accepted
**Owner:** agent-00
**Date:** 2026-11-27

## Context

First.md §7 requires detection that does not become "a collection of path-based
heuristics that generate endless false positives," and §7.1 states: "Do not
implement arbitrary executable Python code inside external detection rules."
Rules must be auditable, versionable, and regression-tested.

## Decision

Detection rules are declarative YAML files with a frozen schema
(`schemas/detection_rule.schema.json`). Required elements: unique id, name,
version, severity, confidence, scope (module), conditions (declarative
field/operator/value expressions), explanation, false-positive notes,
recommended actions, references, and regression test fixtures. YARA is used
alongside for file scanning; neither format embeds executable code.

## Alternatives considered

1. **Python-coded rules** — rejected: executable code in external rule files
   violates First.md §7.1 and makes rule audit and false-positive engineering
   much harder.
2. **Sigma** — rejected: not macOS-native; would require a translation layer and
   does not match MacSOC's object model.
3. **YARA-only** — rejected: YARA fits file scanning but cannot express launchd
   domain logic, permission combinations, or configuration checks; used as a
   rule source inside the YAML rule engine where relevant.

## Consequences

- Positive: rules are human-readable, version-controlled, reviewable, and tested
  with fixtures; false-positive engineering is explicit (allowlists, Team ID,
  signing checks).
- Negative: a rule engine must be built and maintained; expressiveness is
  intentionally limited to declarative conditions.
