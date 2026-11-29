# Phase 0 — Architecture and Foundational Contracts

**Phase status:** DONE — 2026-11-28
**Gate owner:** `agent-00` (only agent-00 may change this status)
**Source:** `docs/First.md` §14 Phase 0, §15, §16
**Gate definition:** `registry/phase-gates.yaml` → `phase-0-foundation`

## 0. How this phase is marked DONE (read by every contributing agent)

- This file is **read-only** for implementation agents. Do not edit it.
- Each contributing agent marks its work DONE **in its own plan file** and in its own `progress/agent-NN.json`: set the `**Plan status:**` header, tick the task checkbox to `[x] DONE — <test command + result>`, and update the progress record.
- After finishing a unit of work, **add focused tests for the code you wrote**; never write tests that read/validate `.md` plans or progress files; run **only your own test paths**, never the whole suite.
- agent-00 verifies every task in the gate table below is DONE, then flips this file to `**Phase status:** DONE` with a date. A task that is not DONE in its owning agent's file does not count.

## 1. Deliverables

- Product requirements & architecture specification (`agent-00`: T-00-01)
- Permission model & shared module interface (`agent-00`: T-00-02…T-00-05)
- Database, event, finding, evidence schemas (`agent-00`: T-00-02)
- Initial test harness (`agent-00`: T-00-06; `agent-10`: T-10-01)
- Threat model (`agent-00`: T-00-07)
- Native API feasibility research (`agent-00`: T-00-08, `agent-09`: T-09-01)
- Core platform skeleton + example module (`agent-01`: T-01-01, -06, -07, -08, -11)

## 2. Gate table (all must be DONE)

| Agent | Required tasks |
|-------|----------------|
| agent-00 | T-00-01, T-00-02, T-00-03, T-00-04, T-00-05, T-00-06, T-00-07, T-00-08 |
| agent-01 | T-01-01, T-01-06, T-01-07, T-01-08, T-01-11 |
| agent-09 | T-09-01 (research only — native track must not block MVP) |
| agent-10 | T-10-01 |

## 3. Acceptance criteria (from First.md §14)

- [ ] Modules can be registered.
- [ ] A sample module can execute.
- [ ] Results can be validated against shared schemas.
- [ ] Findings can be stored.
- [ ] Evidence can be referenced.
- [ ] A module can fail without crashing the workbench.

## 4. Blocked-by note

No module agent may write production module code until T-00-02/T-00-03/T-00-04 are DONE (contracts frozen). See `registry/dependencies.json`.
