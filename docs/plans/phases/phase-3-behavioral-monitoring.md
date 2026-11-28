# Phase 3 — Behavioral Monitoring

**Phase status:** DONE — 2026-11-28
**Gate owner:** `agent-00` (only agent-00 may change this status)
**Prerequisite:** Phase 2 must be DONE
**Source:** `docs/First.md` §14 Phase 3, §8.6
**Gate definition:** `registry/phase-gates.yaml` → `phase-3-behavioral-monitoring`

## 0. How this phase is marked DONE (read by every contributing agent)

- This file is **read-only** for implementation agents. Do not edit it.
- Mark your work DONE **in your own plan file** and `progress/agent-NN.json`: header status, `[x] DONE — <test evidence>` per task, progress update.
- After finishing work, **add focused tests for the code you wrote**; test code only, never plan documents; run **only your own test paths**, never the whole suite.
- agent-00 flips this file to DONE after the gate tasks below are DONE.

## 1. Scope

DataGuard, ForensicKit, FSEvents monitoring, event aggregation, process/filesystem correlation, local monitoring lifecycle, event persistence and recovery.

## 2. Gate table (all must be DONE)

| Agent | Required tasks |
|-------|----------------|
| agent-08 | T-08-01 … T-08-07 (all) |
| agent-10 | T-10-03 (security tests) |

## 3. Acceptance criteria (from First.md §14)

- [ ] Monitoring can start and stop cleanly.
- [ ] Event loss is detectable.
- [ ] The system handles restarts.
- [ ] Monitoring does not cause excessive resource use.
- [ ] Collected forensic evidence can be integrity-verified.

## 4. Notes

- FSEvents is directory-change notification, **not** complete file-access auditing. Do not describe it otherwise.
- agent-08 uses synthetic events; it does not wait for agent-09's native telemetry.
- agent-01's event bus and evidence APIs (Phase 1) are consumed read-only.
