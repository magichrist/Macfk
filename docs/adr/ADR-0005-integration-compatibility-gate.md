# ADR-0005: Integration compatibility gate

**Status:** Accepted
**Owner:** agent-00 (Technical Architect / Integration Lead)
**Date:** 2026-11-27

## Context

Ten agents build modules, core services, UI, and native components
concurrently against the frozen shared contracts (`schemas/**`,
`core/contracts/**`, `pyproject.toml`). Without a gate, agents can drift into
incompatible module manifests, result shapes, or rule formats, and frozen
files can be edited silently.

## Decision

Agent-00 is the integration lead and reviews module manifests and result
outputs against the frozen schemas before they merge:

- Every module manifest validates against `schemas/module_manifest.schema.json`
  (tooling: `scripts/validate_manifest.py`).
- Every `ModuleResult` validates against `schemas/module_result.schema.json`.
- Any change to a frozen file requires agent-00 approval and an ADR in
  `docs/adr/`.
- Gate results are logged in `docs/adr/`; the acceptance criterion is that no
  agent has edited a frozen file without an associated ADR.

## Alternatives considered

1. **No gate** — rejected: concurrent agents would inevitably produce
   incompatible interfaces (First.md §16 rule 10).
2. **Per-agent schema copies** — rejected: duplicates diverge; single source of
   truth under `schemas/` is required.
3. **agent-01 owns the gate** — rejected: agent-01 consumes contracts; agent-00
   freezes them, so agent-00 owns the gate.

## Consequences

- Positive: contracts stay stable within a development iteration; interface
  changes are visible and ADR-documented.
- Negative: merges involving shared files are serialized through agent-00;
  module agents must request contract changes via progress-file blockers rather
  than editing shared files directly.
