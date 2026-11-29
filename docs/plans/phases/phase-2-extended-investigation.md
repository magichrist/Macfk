# Phase 2 — Extended Investigation

**Phase status:** DONE — 2026-11-28
**Gate owner:** `agent-00` (only agent-00 may change this status)
**Prerequisite:** Phase 1 must be DONE
**Source:** `docs/First.md` §14 Phase 2
**Gate definition:** `registry/phase-gates.yaml` → `phase-2-extended-investigation`

## 0. How this phase is marked DONE (read by every contributing agent)

- This file is **read-only** for implementation agents. Do not edit it.
- Mark your work DONE **in your own plan file** and `progress/agent-NN.json`: header status, `[x] DONE — <test evidence>` per task, progress update.
- After finishing work, **add focused tests for the code you wrote**; test code only, never plan documents; run **only your own test paths**, never the whole suite.
- agent-00 flips this file to DONE after all gate tasks below are DONE in their owning agents' files.

## 1. Scope

FileHunter, AccountHunter, ExtensionHunter, DeviceHunter, VulnHunter, BrowserHunter; Baseline Engine, IOC engine, external enrichment, expanded detection rules, timeline, cross-module correlation.

## 2. Gate table (all must be DONE)

| Agent | Required tasks |
|-------|----------------|
| agent-03 | T-03-07 (scheduling auditor after regression coverage), T-03-08 (AccountHunter) |
| agent-04 | T-04-06 (DeviceHunter) |
| agent-05 | T-05-04 (ClamAV), T-05-06, T-05-07 (FileHunter), T-05-08 (BrowserHunter) |
| agent-06 | T-06-06 (permission matrix input) |
| agent-07 | T-07-01 … T-07-06, T-07-08 (VulnHunter, intel, baselines) |
| agent-10 | T-10-02 (integration suite), T-10-04 (false-positive aggregation) |

## 3. Acceptance criteria (from First.md §14)

- [ ] Related findings can be connected.
- [ ] Baseline changes are observable.
- [ ] Indicator lookups work with external access disabled.
- [ ] Browser collection respects scope and privacy.

## 4. Notes

- agent-07's `rules/correlations/**` chains (T-07-07) are a Phase 5 gate but may be developed here; they must stay as investigation patterns, never automatic proof of compromise.
- agent-06 sends permission-matrix content to agent-10 (who owns `docs/permissions/**`); agent-06 does not edit agent-10's docs.
