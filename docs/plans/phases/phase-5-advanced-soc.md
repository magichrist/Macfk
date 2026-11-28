# Phase 5 — Advanced SOC Features and Professional Release

**Phase status:** DONE — 2026-11-28
**Gate owner:** `agent-00` (only agent-00 may change this status)
**Prerequisite:** Phases 0–4 must be DONE
**Source:** `docs/First.md` §14 Phase 5, §20, §21, §22
**Gate definition:** `registry/phase-gates.yaml` → `phase-5-advanced-soc`

## 0. How this phase is marked DONE (read by every contributing agent)

- This file is **read-only** for implementation agents. Do not edit it.
- Mark your work DONE **in your own plan file** and `progress/agent-NN.json`: header status, `[x] DONE — <test evidence>` per task, progress update.
- After finishing work, **add focused tests for the code you wrote**; test code only, never plan documents; run **only your own test paths**. Only agent-10 runs the full suite, and only here at final validation (T-10-08).
- agent-00 flips this file to DONE after the gate tasks below are DONE.

## 1. Scope

Advanced rule correlations, baseline learning, alert lifecycle, case management, extended IOC sources, rule updates, SIEM export, optional central collector research, advanced reporting, packaging, signing, security review, compatibility report, release artifacts.

## 2. Gate table (all must be DONE)

| Agent | Required tasks |
|-------|----------------|
| agent-00 | T-00-09 (integration compatibility gate) |
| agent-07 | T-07-07 (correlation rules + four example chains) |
| agent-10 | T-10-06, T-10-07, T-10-08 |

## 3. Acceptance criteria (from First.md §14 / §21)

- [ ] Workbench launches reliably.
- [ ] All first-release modules work independently.
- [ ] Findings can be inspected.
- [ ] Evidence can be verified.
- [ ] Reports can be exported.
- [ ] Modules do not require unnecessary elevation.
- [ ] Detection engine correlates selected cross-module findings.
- [ ] Regression tests pass.
- [ ] Supported macOS matrix documented.
- [ ] No unresolved critical security defects.

## 4. Deliverables checklist (First.md §20)

Working Python package; independent modules; functional TUI; shared result schemas; manifests; SQLite + migrations; rule engine + rule repo; evidence manager; timeline; reporting; TI interfaces; baseline comparison; integration/regression tests; macOS hardware results; permission docs; install/uninstall docs; threat model; developer & analyst guides; known limitations; release packaging.

## 5. Future work explicitly out of scope for this release

Endpoint response and automatic remediation require a separate safety and authorization design. Do not add them here.
