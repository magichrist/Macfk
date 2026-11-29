# Phase 4 — Native Endpoint Security

**Phase status:** DONE — 2026-11-28
**Gate owner:** `agent-00` (only agent-00 may change this status)
**Prerequisite:** Phase 3 must be DONE; native track may develop earlier but cannot ship before gate
**Source:** `docs/First.md` §8.3, §14 Phase 4
**Gate definition:** `registry/phase-gates.yaml` → `phase-4-native-endpoint-security`

## 0. How this phase is marked DONE (read by every contributing agent)

- This file is **read-only** for implementation agents. Do not edit it.
- Mark your work DONE **in your own plan file** and `progress/agent-NN.json`: header status, `[x] DONE — <test evidence>` per task, progress update.
- After finishing work, **add focused tests for the code you wrote**; test code only, never plan documents; run **only your own test paths**, never the whole test suite.
- agent-00 flips this file to DONE after the gate tasks below are DONE.

## 1. Scope

Swift Endpoint Security system extension, notification-only event collection, native event normalization, Python/native transport, packaging/signing/entitlements, install/uninstall/approval, OSLog bridge, Network Extension feasibility note, native event ingestion in core.

## 2. Gate table (all must be DONE)

| Agent | Required tasks |
|-------|----------------|
| agent-09 | T-09-02, T-09-03, T-09-04, T-09-05, T-09-06, T-09-07, T-09-08 |
| agent-01 | T-01-14 (bounded-queue native ingestion adapter) |
| agent-10 | T-10-05 (compatibility matrix) |

## 3. Acceptance criteria (from First.md §14)

- [ ] Extension installs correctly on supported Macs.
- [ ] Events reach the local event engine.
- [ ] Queue pressure is handled.
- [ ] Extension failure does not destabilize macOS.
- [ ] Uninstalling restores the previous state.
- [ ] No blocking behavior exists in this phase.

## 4. Notes

- Endpoint Security requires a dedicated entitlement and properly entitled system extension; Network Extension has separate requirements. Both are separate engineering projects, not ordinary Python modules.
- No blocking/authorization decisions. No silent extension installation.
- This track must not block the Python-only MVP (Phase 0 research task T-09-01 may proceed independently).
