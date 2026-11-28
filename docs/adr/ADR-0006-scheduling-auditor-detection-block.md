# ADR-0006: Scheduling-auditor detection building block under scripts/ (option a)

**Status:** Accepted
**Owner:** agent-00 (Technical Architect / Integration Lead)
**Date:** 2026-11-28

## Context

T-03-07 ("Incorporate scheduling auditor") is a Phase 2 gate requirement for
agent-03 (registry/phase-gates.yaml, phase-2-extended-investigation). The
task is BLOCKED because no scheduling-auditor detection logic exists anywhere
in the repository: agent-03 searched exhaustively and found no
modules/scheduling_auditor or equivalent code. First.md §398 references a
"previously developed scheduling auditor" to be incorporated into
PersistenceHunter after its detection logic is covered by regression tests,
but no such module or code is present.

agent-03's Phase 1 gate tasks (T-03-01…T-03-06, T-03-09) are DONE and
verified; only T-03-07 (and T-03-08) remain for Phase 2. agent-03 has
explicitly requested that agent-00 "provide scheduling-auditor code or
descope T-03-07" (progress/agent-03.json).

Ownership boundaries: agent-00 owns `scripts/**` and `docs/adr/**`;
agent-03 exclusively owns `modules/persistence_hunter/**` and
`rules/persistence/**`. agent-00 must not edit agent-03's files.

## Decision

Option (a): provide a minimal scheduling-auditor detection building block
under `scripts/` (agent-00 owned), with a declarative detection-rule YAML and
a focused test, so agent-03 can integrate it into PersistenceHunter from its
own domain:

- `scripts/scheduling_auditor.py` — read-only detection module. Snapshots
  launchd jobs and cron entries (read-only, never modifies the system) and
  evaluates declarative conditions from a rule YAML.
- `scripts/scheduling_auditor_rule.yaml` — detection rule
  `MAC-PERSIST-SCHED-001` conforming to `schemas/detection_rule.schema.json`,
  scoped to `persistence_hunter`. Flags launchd jobs/cron entries that launch
  an executable from /tmp or per-user temp folders, and world-writable
  launchd plists.
- `scripts/tests/test_scheduling_auditor.py` — focused tests exercising rule
  loading/schema validation and the condition evaluator against synthetic
  entries (no host state dependency).

Test evidence: `python -m pytest scripts/tests/test_scheduling_auditor.py -q`
→ 7 passed. Rule validates against `schemas/detection_rule.schema.json`.
Core contracts unaffected: `python -m pytest core/contracts/ -q` → 40 passed.

Detection logic stays in Python (executable code) and the rule stays
declarative YAML with no embedded code, consistent with First.md §7.1 ("Do
not implement arbitrary executable Python code inside external detection
rules") and ADR-0002.

agent-03 imports/wires `scripts/scheduling_auditor.py` into PersistenceHunter
and may promote `scheduling_auditor_rule.yaml` into `rules/persistence/`
when integrating. agent-00 does not touch `modules/persistence_hunter/**` or
`rules/persistence/**`.

## Alternatives considered

1. **Option (b) — ADR descoping T-03-07** (formally noting the scheduling
   auditor was never developed). Rejected: it would leave a Phase 2
   persistence-detection gap. Scheduling (launchd/cron) persistence is a core
   macOS persistence mechanism (First.md §398), and agent-03 explicitly asked
   agent-00 to provide the code. Providing the building block genuinely
   unblocks the gate without crossing ownership boundaries.

2. **Place detection logic directly in `modules/persistence_hunter/` or
   `rules/persistence/`.** Rejected: those are agent-03's exclusive domain;
   agent-00 must not edit them. A `scripts/`-provided building block respects
   ownership while still unblocking integration.

3. **Embed executable detection logic inside the rule YAML.** Rejected:
   First.md §7.1 forbids executable code in external detection rules; logic
   stays in the Python module, the rule stays declarative.

## Consequences

- Positive: T-03-07 is unblocked — agent-03 can mark it DONE after
  integrating the provided module/rule; the rule is declarative,
  schema-validated, and regression-tested; no agent-03 files are touched;
  First.md §7.1 / ADR-0002 declarative-rule principles are honored.
- Negative: agent-03 must import and wire the `scripts/` module into
  PersistenceHunter (integration work owned by agent-03); the rule lives
  under `scripts/` rather than `rules/persistence/` until agent-03 promotes
  it; adds a small cross-agent dependency (agent-00 provides, agent-03
  integrates).
