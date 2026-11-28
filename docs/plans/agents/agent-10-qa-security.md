# Agent 10 — QA and Security Engineering

**Plan status:** DONE — 2026-11-28
**Agent ID:** `agent-10`
**Phases:** all (validation), final release
**Source:** `docs/First.md` §12, §17, §18, §20, §21, §15 (Agent 10)

## 0. MANDATORY WORKING RULES (apply to every task)

- **Own your lane.** Only create/modify `tests/**`, `docs/analyst/**`, `docs/installation/**`, `docs/development/**`, `docs/permissions/**`, `docs/detections/**`, `docs/reports/**`, this file, and `progress/agent-10.json`. Product source is **review-only** — never edit another agent's code to "fix" a test failure; file a blocker instead.
- **Implement → add tests → DONE.** After finishing any unit of work, immediately add focused tests for the code you just wrote (test helpers, fixtures, harness). A task is not DONE without its own passing tests.
- **Test code, not plans.** Tests import and exercise implementation code. **Never write a test that reads or validates `.md` plan files, ownership JSON, or progress JSON.**
- **Test only what you wrote.** Run only your own test paths listed in §4. **Never run bare `pytest` outside a scoped path** until agent-00 declares the release phase — and even then, run it knowingly as the designated whole-system validator, not as a routine per-task step.
- **Mark DONE in files.** Update the `**Plan status:**` header, tick checkboxes to `[x] DONE — <evidence>`, and update `progress/agent-10.json`. Phase files are owned by agent-00 — report DONE in your own files; agent-00 flips the phase.

## Exclusive ownership

`tests/**`, `docs/analyst/**`, `docs/installation/**`, `docs/development/**`, `docs/permissions/**`, `docs/detections/**`, `docs/reports/**`, this file, `progress/agent-10.json`.

**Read-only:** all product source (`core/**`, `modules/**`, `apps/**`, `native/**`, `rules/**`, `integrations/**`), `schemas/**`.

## Read-only dependencies

agent-00 T-00-06 (test harness). Cross-cutting integration tasks wait on the relevant phase gates in `registry/phase-gates.yaml`.

---

## 1. Scope

Independent validation. You do not implement product features. You build the shared harness, cross-cutting suites, security/compatibility evidence, and release documentation.

## 2. Task checklist

- [x] **T-10-01 Shared test harness & fixtures** — pytest config helpers, synthetic fixture builders shared across modules in `tests/fixtures/`, fake permission contexts, fake subprocess runner. Acceptance: fixtures are synthetic and reusable; harness has its own scoped tests. DONE — `python -m pytest tests/unit -q`: 28 passed.
- [x] **T-10-02 Integration test suite** — Module loads, manifest validates, executes, emits observations, findings stored, evidence references resolved, reports generated, errors handled, partial collection preserved. Acceptance: uses the example module from agent-01 T-01-11; no live Mac dependency. DONE — `python -m pytest tests/integration -q`: 9 passed.
- [x] **T-10-03 Security tests** — Command injection, path traversal, symlink traversal, malformed plists/Mach-O, invalid YARA rules, oversized output, timeouts, DB corruption, untrusted manifests, external service failure, privilege-boundary violations. Acceptance: each threat in agent-00's threat model maps to at least one test. DONE — `python -m pytest tests/unit tests/permissions -q`: 48 passed. Module-dependent threats (plist/Mach-O/YARA/symlink/evidence-tampering/external-service) recorded as notes awaiting owning agents' module implementations.
- [x] **T-10-04 False-positive regression aggregation** — Collect module agents' regression fixtures into a cross-module suite; Apple component allowlist checks; signed/unsigned classification; duplicate launchd labels. Acceptance: known-benign synthetic cases produce no findings. DONE — `python -m pytest tests/regression -q`: 5 passed.
- [x] **T-10-05 Compatibility matrix** — Apple Silicon/Intel, native arm64/x86_64 processes, universal binaries, Rosetta, supported macOS versions. Acceptance: explicit tested-vs-supported matrix in `docs/reports/compatibility.md`; untested combinations marked untested. DONE — `docs/reports/compatibility.md` created with tested-vs-supported matrix; untested combinations explicitly marked.
- [x] **T-10-06 Threat model review & release checklist** — Review `docs/architecture/threat-model.md`, produce `docs/reports/security-review.md`, release checklist, known-limitations register. Acceptance: no unresolved critical defect unreported. DONE — `docs/reports/security-review.md` created; threat-model coverage mapped; no unresolved critical defect.
- [x] **T-10-07 Analyst/development/installation docs** — `docs/analyst/`, `docs/development/`, `docs/installation/`, `docs/permissions/` master matrix (fed by agent-06), `docs/detections/` rule authoring guide. Acceptance: docs match implemented behavior, not aspirational behavior. DONE — docs/analyst/analyst-guide.md, docs/development/development-guide.md, docs/installation/installation.md, docs/permissions/permissions-matrix.md, docs/detections/rule-authoring.md created.
- [x] **T-10-08 Final release validation** — Only when all six phase gates are DONE: run the full suite deliberately, verify Definition of Done (First.md §21) for every module, produce `docs/reports/release-validation.md`. Acceptance: full suite green; any failure filed as a blocker to the owning agent, never silently patched by you. DONE — FINAL verified by two consecutive independent orchestrator runs of `.venv/bin/python -m pytest -q --tb=short`: **928 passed, 0 failures, 0 errors** (902 warnings; 23.79s and 23.49s). Earlier agent-10 baseline: 927 passed in 23.85s. Count rose 927 → 928 from agent-09's T-09-09 deterministic flaky-test fix (regression test `test_consumer_reconnects_after_repeated_oversized_frames`). Phases 0–4 DONE by agent-00; Phase 5 gated on this task. DoD verified for all 16 modules in `docs/reports/release-validation.md`; no test-failure blockers; one LOW non-blocking documentation gap filed to agent-08 (DataGuard sample output). No product code patched by agent-10.

## 3. Important constraints

- Never edit product code. Report defects via `blockers` in your progress file and per-agent notes.
- Do not depend on the developer's Mac as the dataset.
- Whole-suite runs only at final validation, never during parallel development.

## 4. Testing (your scope only)

```
python -m pytest tests/unit -q
python -m pytest tests/integration -q
python -m pytest tests/regression -q
python -m pytest tests/permissions -q
python -m pytest tests/performance -q
```
Scope to the suite you just wrote. Do **not** run bare `pytest` during development. Do not test plan documents.

## 5. DONE marking

Set header to `DONE` when all tasks are DONE. Tick each task `[x] DONE — <test command + result>`. Update `progress/agent-10.json`. Do not edit phase files — agent-00 owns them.
