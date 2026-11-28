# Agent 01 — Core Platform

**Plan status:** DONE
**Agent ID:** `agent-01`
**Phases:** 0, 1, 3 (event ingestion), 4 (native adapter)
**Source:** `docs/First.md` §4, §5.3, §5.4, §6, §14

## 0. MANDATORY WORKING RULES (apply to every task)

- **Own your lane.** Only create/modify files listed in **Exclusive ownership** below. Shared contracts, other agents' modules, and `tests/**` (agent-10) are read-only.
- **Implement → add tests → DONE.** After finishing any unit of work, immediately add focused tests for the code you just wrote. A task is not DONE without its own passing tests.
- **Test code, not plans.** Tests import and exercise implementation code. **Never write a test that reads or validates `.md` plan files, ownership JSON, or progress JSON.**
- **Test only what you wrote.** Run only your own test paths listed in §4. **Never run bare `pytest`** — other agents' code is incomplete and their failures are not yours.
- **Mark DONE in files.** When a task is complete, update the `**Plan status:**` header, tick the checkbox to `[x] DONE — <evidence>`, and update `progress/agent-01.json`. Phase files are owned by agent-00; report DONE in your own files and agent-00 flips the phase.

## Exclusive ownership

`core/module_manager/**`, `core/execution/**`, `core/permissions/**`, `core/event_bus/**`, `core/normalization/**`, `core/storage/**`, `core/findings/**`, `core/evidence/**`, `core/reporting/**`, `core/logging/**`, `core/detection/**`, `core/correlation/**`, `integrations/base/**`, `apps/launcher/**`, this file, `progress/agent-01.json`.

**Explicitly NOT yours:** `core/contracts/**` (agent-00), `core/baselines/**` and `core/threat_intel/**` (agent-07), `tests/**` (agent-10), `apps/workbench/**` (agent-02).

## Read-only dependencies

agent-00 tasks T-00-01…T-00-06 (frozen contracts, schemas, manifest format, test harness). Module agents depend on your T-01-01, T-01-02, T-01-05, T-01-06, T-01-07, T-01-08, T-01-10 — prioritize those.

---

## 1. Scope

Implement the shared infrastructure every module imports. Do not implement investigation modules (other agents do). Your code must let a module fail without crashing the workbench.

## 2. Task checklist

- [x] T-01-01 Module Manager — Discovery via manifest scan, load/validate manifests against `schemas/module_manifest.schema.json`, compatibility/dependency checks, permission reporting, launch, output capture, result-schema validation, failure isolation, module health. DONE — `python -m pytest core/module_manager/tests/ -q` → 12 passed.
- [x] T-01-02 Execution engine — `asyncio` execution, timeouts from manifest, cancellation support, progress reporting for long modules, concurrency limits. DONE — `python -m pytest core/execution/tests/ -q` → 20 passed (incl. engine).
- [x] T-01-03 Permission context — Runtime enforcement of Level 0–3 model (First.md §11), availability recording, reduced-privilege execution, collection-gap generation. DONE — `python -m pytest core/permissions/tests/ -q` → 10 passed.
- [x] T-01-04 Event bus — Typed event publishing/subscription for observations, findings, and lifecycle events; bounded queues. Acceptance: subscriber receives typed events; backpressure does not grow unbounded. DONE — `python -m pytest core/event_bus/tests/ -q` → 11 passed.
- [x] T-01-05 Normalization pipeline — Convert collector output into `Observation` and `Event` models from `core.contracts`; UTC timestamps with original context; process identity includes PID + start time. Acceptance: normalized output validates against schemas. DONE — `python -m pytest core/normalization/tests/ -q` → 4 passed.
- [x] T-01-06 SQLite storage + migrations — Schema for ModuleRun, Observation, Event, Finding, Evidence, IOC; migrations, foreign keys, transactions per collection session, WAL, indexes, retention config, integrity validation, export/backup. DONE — `python -m pytest core/storage/tests/ -q` → 12 passed.
- [x] T-01-07 Finding manager — Create/dedupe findings, severity and confidence as separate dimensions, first_seen/last_seen, investigation status, analyst notes, suppression rules, linking related findings. Acceptance: same rule+object dedupes into one finding with updated last_seen. DONE — `python -m pytest core/findings/tests/ -q` → 11 passed.
- [x] T-01-08 Evidence manager — Evidence registration, SHA-256 hashing, integrity checks, collection metadata/timestamps, source tracking, relationships, retention, investigation export references. Acceptance: hash mismatch detected; evidence reference resolves to a registered record. DONE — `python -m pytest core/evidence/tests/ -q` → 6 passed.
- [x] T-01-09 Reporting engine — Interfaces plus JSON/JSONL/Markdown/HTML/CSV exporters and ZIP evidence-package support; reproducible reports. Acceptance: same input produces byte-stable JSON report; tabular inventory exports CSV. DONE — `python -m pytest core/reporting/tests/ -q` → 8 passed.
- [x] T-01-10 Detection engine — Load declarative versioned YAML rules, evaluate observations/events, operators (`equals`, `is_under`, etc.), severity/confidence assignment, dedupe, suppression, rule schema validation. No executable Python in rules. Acceptance: a sample rule from First.md §7.1 evaluates correctly; malformed rule rejected. DONE — `python -m pytest core/detection/tests/ -q` → 11 passed.
- [x] T-01-11 Example module — A minimal module implementing `SecurityModule` that returns a schema-valid `ModuleResult` with an observation, a finding, and an evidence reference; runnable via launcher. Acceptance: Phase 0 acceptance criteria from First.md §14 satisfied. DONE — `python -m pytest apps/launcher/tests/ -q` → 5 passed (incl. example-module result validation).
- [x] T-01-12 Safe subprocess runner — Argument arrays only, no `shell=True`, timeouts, output-size cap, executable path validation, exit-code preservation, tool-version recording, secret redaction in displayed output. DONE — `python -m pytest core/execution/tests/test_subprocess_runner.py -q` → 11 passed.
- [x] T-01-13 Launcher CLI — Typer CLI in `apps/launcher/` to list modules and run one module by id with options. Acceptance: `python -m apps.launcher.main list` and `run <id>` work; no full scan required. DONE — `python -m pytest apps/launcher/tests/ -q` → 5 passed (incl. example-module result validation).
- [x] T-01-14 Native event ingestion adapter (Phase 4) — Bounded-queue ingestion of Swift/native events into event bus, replay/recovery, event-loss reporting. Depends on agent-09's transport contract. Acceptance: simulated burst is bounded; dropped events are reported. DONE — `core/event_bus/native_ingestor.py` + `core/event_bus/tests/test_native_ingestor.py`; `python -m pytest core/event_bus/tests -q` → 22 passed (11 pre-existing bus tests + 11 new: bounded burst, on_backpressure dropped-event reporting, replay/recovery, real EventConsumer/Unix-socket integration).

## 3. Ordering note

Prioritize T-01-01, -02, -05, -06, -07, -08, -10, -11 first — module agents are blocked on those interfaces. T-01-14 can wait for Phase 4.

## 4. Testing (your scope only)

```
python -m pytest core/module_manager/tests core/execution/tests core/storage/tests core/findings/tests core/evidence/tests -q
python -m pytest core/detection/tests core/normalization/tests core/event_bus/tests core/permissions/tests core/reporting/tests core/logging/tests -q
python -m pytest apps/launcher/tests -q
```
Scope to the subsystem you just changed. Do **not** run bare `pytest`. Do not test plan documents.

## 5. DONE marking

Set header to `DONE` when your gate tasks are DONE. Tick each task `[x] DONE — <test command + result>`. Update `progress/agent-01.json` (including `blockers` if any interface was missing). Do not edit phase files — agent-00 owns them.
