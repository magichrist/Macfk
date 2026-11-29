# Agent 00 — Technical Architect / Integration Lead

**Plan status:** DONE
**Agent ID:** `agent-00`
**Phases:** 0 (primary), 4, 5 (gates)
**Source:** `docs/First.md` §5, §6, §7, §9, §14, §15, §16, §21

## 0. MANDATORY WORKING RULES (apply to every task)

- **Own your lane.** You may only create/modify files listed in **Exclusive ownership** below. Everything else is read-only. Never edit another agent's files.
- **Implement → add tests → DONE.** After you finish a unit of work, immediately add focused tests/validation for the code or schema you just wrote. A task is not DONE without its own tests.
- **Test code, not plans.** Tests must import and exercise implementation code or validate schemas programmatically. **Never write a test that reads or validates `.md` plan files, ownership JSON, or progress JSON.**
- **Test only what you wrote.** Run only your own test paths listed in §4. **Never run bare `pytest`** (the whole suite) — other agents' code is incomplete and their failures are not yours.
- **Mark DONE in files.** When a task is complete, set the `**Plan status:**` header, change its checkbox to `[x] DONE — <evidence>`, and update `progress/agent-00.json`. You own `phases/*.md`: flip a phase to `**Phase status:** DONE` only after every gate task in `registry/phase-gates.yaml` for that phase reports DONE.

## Exclusive ownership

`pyproject.toml`, `README.md`, `LICENSE`, `CONTRIBUTING.md`, `ARCHITECTURE.md`, `schemas/**`, `core/contracts/**`, `core/__init__.py`, `docs/adr/**`, `docs/architecture/**`, `scripts/**`, `docs/plans/README.md`, `docs/plans/00-subagent-contract.md`, `docs/plans/registry/**`, `docs/plans/phases/**`, this file, `progress/agent-00.json`.

**Read-only for you:** `docs/First.md`, all other agent files/progress files.

## Read-only dependencies

None. You are the first agent. All other agents depend on you.

---

## 1. Scope

Freeze the shared architecture so 10 other agents can build concurrently without incompatible contracts. You do **not** implement modules.

## 2. Task checklist

- [x] **T-00-01 Product & architecture documents** — DONE — `python -m pytest core/contracts/tests/test_documentation.py -q` → ARCHITECTURE.md covers all 16 module boundaries and shared services; CONTRIBUTING.md documents branch convention, ownership rules, DONE protocol, and scoped-test usage.
- [x] **T-00-02 JSON schemas** — DONE — `python -m pytest core/contracts/tests/test_schemas.py -q` → 8 valid examples pass, 5 invalid instances (missing severity, arbitrary confidence float, unknown status, missing required fields) rejected.
- [x] **T-00-03 Shared contracts package** — DONE — `python -m pytest core/contracts/tests/test_enums.py test_models.py test_protocol.py -q` → `SecurityModule` protocol, `ModuleResult` with all five statuses, `Observation`/`Event`/`Finding`/`Evidence`/`IOC`/`CollectionGap` models; sample `ModuleResult` serializes to a schema-valid payload.
- [x] **T-00-04 Module manifest format + template** — DONE — `python -m pytest core/contracts/tests/test_manifest_loader.py -q` → canonical YAML template at `schemas/examples/manifests/valid.yaml` validates against `module_manifest.schema.json`; `manifest_loader.load_manifest` validates + parses; `missing_permissions()` computes undeclared-required permissions for runtime enforcement by the execution layer.
- [x] **T-00-05 Architecture Decision Records** — DONE — `python -m pytest core/contracts/tests/test_documentation.py::test_adrs_have_required_sections -q` → ADR-0001…0004 each state Context, Decision, Alternatives, Consequences.
- [x] **T-00-06 Initial test harness** — DONE — `python -m pytest core/contracts/tests/test_cli_scripts.py -q` → 5 passed: `scripts/test.sh <path>` requires an explicit path, refuses `.`, rejects missing paths, runs pytest on an explicit path; `scripts/lint.sh` runs cleanly (shellcheck unavailable → `bash -n` fallback). `pyproject.toml` configured with pytest; `scripts/dev_setup.sh` bootstraps the venv.
- [x] **T-00-07 Threat model** — DONE — `python -m pytest core/contracts/tests/test_documentation.py::test_threat_model_covers_all_twelve_threats -q` → all 12 First.md §12 threats, each with mitigation owner and agent-10 test area.
- [x] **T-00-08 Native API feasibility note** — DONE — `python -m pytest core/contracts/tests/test_documentation.py::test_native_feasibility_states_separate_track -q` → covers ES entitlement, Network Extension, OSLogStore, FSEvents limits, code signing; states native work is a separate track that must not block Python MVP.
- [x] **T-00-09 Integration compatibility gate** — DONE — `python scripts/validate_manifest.py <manifest>` returns 0/1/2 for valid/invalid/usage; `pytest core/contracts/tests/test_validate_manifest.py -q` passes; ADR-0005 documents the gate; no frozen file has been edited by another agent yet (baseline clean).
- [x] **T-00-10 Scheduling-auditor detection building block (T-03-07 blocker)** — DONE — `python -m pytest scripts/tests/test_scheduling_auditor.py -q` → 7 passed; `scripts/scheduling_auditor_rule.yaml` validates against `schemas/detection_rule.schema.json`; ADR-0006 accepted; no agent-03 files touched (`modules/persistence_hunter/**`, `rules/persistence/**` read-only). T-03-07 blocker resolved via option (a).

---

## 3. Preconditions for other agents

Do not declare Phase 0 DONE until T-00-01…T-00-08 are DONE and agent-01's example module (T-01-11) is DONE.

## 4. Testing (your scope only)

Commands you may run:
```
python -m pytest core/contracts/ -q
python -m jsonschema --help   # or a scoped schema validation script you own
shellcheck scripts/*.sh       # lint only scripts you own
```
Do **not** run bare `pytest`. Do not write tests that read plan documents.

## 5. DONE marking

Update the header to `DONE` when all tasks are DONE. Tick each task with `[x] DONE — <test command + result>`. Update `progress/agent-00.json`. After all phase gates pass, set the corresponding `phases/*.md` status to `DONE` and record the date in `progress/agent-00.json` → `notes`.
