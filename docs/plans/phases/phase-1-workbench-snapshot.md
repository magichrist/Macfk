# Phase 1 — Core Workbench and Snapshot Modules

**Phase status:** DONE — 2026-11-28
**Gate owner:** `agent-00` (only agent-00 may change this status)
**Prerequisite:** Phase 0 must be DONE
**Source:** `docs/First.md` §14 Phase 1, §23
**Gate definition:** `registry/phase-gates.yaml` → `phase-1-workbench-snapshot`

## 0. How this phase is marked DONE (read by every contributing agent)

- This file is **read-only** for implementation agents. Do not edit it.
- Each contributing agent marks its work DONE **in its own plan file** and its own `progress/agent-NN.json`: set `**Plan status:**`, tick the task to `[x] DONE — <test command + result>`, update progress.
- After finishing a unit of work, **add focused tests for that code**; test implementation code only (never `.md` plans or progress JSON); run **only your own test paths**, never the whole suite.
- agent-00 checks the gate table and flips this file to `DONE` with a date. Your phase contribution is DONE only when agent-00 can see it in your files.

## 1. Modules in this phase

SystemProfiler, ProcHunter, NetHunter, MalwareHunter, PersistenceHunter, PrivacyHunter, HardeningAudit, LogHunter — plus Module Manager, storage, findings, evidence, basic rules, reporting and the workbench TUI.

## 2. Gate table (all must be DONE)

| Agent | Required tasks |
|-------|----------------|
| agent-01 | T-01-02, T-01-03, T-01-04, T-01-05, T-01-09, T-01-10, T-01-12, T-01-13 |
| agent-02 | T-02-01 … T-02-10 |
| agent-03 | T-03-01, T-03-02, T-03-03, T-03-04, T-03-05, T-03-06, T-03-09 |
| agent-04 | T-04-01, T-04-02, T-04-03, T-04-04, T-04-05, T-04-07 |
| agent-05 | T-05-01, T-05-02, T-05-03, T-05-05, T-05-09 |
| agent-06 | T-06-01, T-06-02, T-06-03, T-06-04, T-06-05, T-06-07 |

## 3. Acceptance criteria (from First.md §14)

- [ ] Each tool works independently.
- [ ] Modules do not require a complete scan.
- [ ] Results follow shared schemas.
- [ ] Partial permissions are reported (PARTIAL + collection gap).
- [ ] Reports are reproducible.
- [ ] The workbench can navigate and inspect findings.

## 4. Non-interference reminder

Module agents 03–06 own disjoint module + rule directories. agent-02 owns only `apps/workbench/**`. agent-10 owns all shared `tests/**`. No agent edits another's files or runs the whole suite.
