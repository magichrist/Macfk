# Agent 08 — DFIR and Behavioral Monitoring

**Plan status:** DONE
**Agent ID:** `agent-08`
**Phases:** 3
**Source:** `docs/First.md` §3 (Modules 15, 14), §8.6, §14 (Phase 3), §15 (Agent 8)

## 0. MANDATORY WORKING RULES (apply to every task)

- **Own your lane.** Only create/modify `modules/forensic_kit/**`, `modules/data_guard/**`, `rules/ransomware/**`, this file, and `progress/agent-08.json`. Everything else is read-only.
- **Implement → add tests → DONE.** After finishing any unit of work, immediately add focused tests for the code you just wrote. A task is not DONE without its own passing tests.
- **Test code, not plans.** Tests import and exercise implementation code and rule evaluation. **Never write a test that reads or validates `.md` plan files, ownership JSON, or progress JSON.**
- **Test only what you wrote.** Run only your own module test paths listed in §4. **Never run bare `pytest`** — other agents' code is incomplete and their failures are not yours.
- **Mark DONE in files.** Update the `**Plan status:**` header, tick checkboxes to `[x] DONE — <evidence>`, and update `progress/agent-08.json`. Phase files are owned by agent-00 — report DONE in your own files; agent-00 flips the phase.

## Exclusive ownership

`modules/forensic_kit/**`, `modules/data_guard/**`, `rules/ransomware/**`, this file, `progress/agent-08.json`.

**Read-only:** `core/contracts/**`, `core/evidence/**`, `core/event_bus/**`, `core/storage/**`, `schemas/**`, `native/**` (agent-09), other modules/rules.

## Read-only dependencies

agent-01 T-01-01, -04, -06, -08, -10 (module manager, event bus, storage, evidence manager, detection engine). Native telemetry (agent-09) is **not** a prerequisite — use synthetic events.

---

## 1. Scope

ForensicKit and DataGuard (Phase 3 modules), plus FSEvents-based monitoring lifecycle. Standard per-module layout required.

## 2. Task checklist

- [x] **T-08-01 DONE** — `python -m pytest modules/forensic_kit/tests -q → 21 passed` (profiles, authorized scope selection, default profile excludes sensitive artifacts, missing-tool/timeout/malformed-input handling)
- [x] **T-08-02 DONE** — `python -m pytest modules/forensic_kit/tests -q → 21 passed` (manifest validates SHA-256/UTC timestamps/duplicate IDs; SHA-256 hashing on collected artifacts; failures recorded as gaps, never hidden)
- [x] **T-08-03 DONE** — `python -m pytest modules/forensic_kit/tests -q → 21 passed` (ZIP export, deduplication by SHA-256, verify detects TAMPERED and MISSING artifacts, package structure documented)
- [x] **T-08-04 DONE** — `python -m pytest modules/data_guard/tests -q → 36 passed` (all eight collectors over synthetic streams, raw-vs-derived separation, linear scaling on 2000-event burst)
- [x] **T-08-05 DONE** — `python -m pytest modules/data_guard/tests -q → 36 passed` (baseline/rate/anomaly findings, MAC-RANSOM-001..006 via rules/ransomware, findings never say "confirmed", cp bulk-copy false-positive regression passes)
- [x] **T-08-06 DONE** — `python -m pytest modules/data_guard/tests -q → 36 passed` (start/stop/idempotent, bounded queue drops + loss report, restart after stop, no leaked tasks, handler isolation; FSEvents-not-complete-auditing limit stated in README/monitor docstring)
- [x] **T-08-07 DONE** — README per module written; `modules/forensic_kit/sample_output/` contains synthetic manifest.json + artifact (manifest validates, SHA-256 matches); rule regression fixtures under `modules/data_guard/tests/fixtures/rules/`; no live Mac dependency anywhere in tests or samples

## 3. Important constraints

- Preserve original evidence; never silently alter collected artifacts.
- No memory acquisition in first release.
- No automatic blocking/ejection of devices or processes.
- Behavioral findings are hypotheses, not proof.

## 4. Testing (your scope only)

```
python -m pytest modules/forensic_kit/tests -q
python -m pytest modules/data_guard/tests -q
```
Run only the module you just changed. Do **not** run bare `pytest`. Do not test plan documents.

## 5. DONE marking

Set header to `DONE` when all tasks are DONE. Tick each task `[x] DONE — <test command + result>`. Update `progress/agent-08.json`. Do not edit phase files — agent-00 owns them.
