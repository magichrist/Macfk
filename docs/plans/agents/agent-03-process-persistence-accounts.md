# Agent 03 — Process, Persistence and Accounts

**Plan status:** DONE
**Agent ID:** `agent-03`
**Phases:** 1, 2
**Source:** `docs/First.md` §3 (Modules 02, 05, 10), §7.3, §14, §23

## 0. MANDATORY WORKING RULES (apply to every task)

- **Own your lane.** Only create/modify the three module directories, the three rule directories, this file, and `progress/agent-03.json` listed below. Everything else is read-only.
- **Implement → add tests → DONE.** After finishing any unit of work, immediately add focused tests for the code you just wrote. A task is not DONE without its own passing tests.
- **Test code, not plans.** Tests import and exercise implementation code and rule evaluation. **Never write a test that reads or validates `.md` plan files, ownership JSON, or progress JSON.**
- **Test only what you wrote.** Run only your own module test paths listed in §4. **Never run bare `pytest`** — other agents' code is incomplete and their failures are not yours.
- **Mark DONE in files.** Update the `**Plan status:**` header, tick checkboxes to `[x] DONE — <evidence>`, and update `progress/agent-03.json`. Phase files are owned by agent-00 — report DONE in your own files; agent-00 flips the phase.

## Exclusive ownership

`modules/proc_hunter/**`, `modules/persistence_hunter/**`, `modules/account_hunter/**`, `rules/process/**`, `rules/persistence/**`, `rules/accounts/**`, this file, `progress/agent-03.json`.

**Read-only:** `core/contracts/**`, `core/detection/**`, `core/findings/**`, `schemas/**`, all other modules and rules.

## Read-only dependencies

agent-01 T-01-01, -02, -05, -06, -07, -08, -10 (module manager, execution, normalization, storage, findings, evidence, detection engine).

---

## 1. Scope

Three independent modules. Priority order from First.md §23: **PersistenceHunter first, then ProcHunter**, then AccountHunter (Phase 2). Every module must follow the standard per-module layout: `manifest.yaml`, `module.py`, `collector.py`, `normalizer.py`, `detections.py`, `models.py`, `config.yaml`, `tests/`, `README.md`, plus sample output.

## 2. Task checklist

**Execution order note:** Per First.md §23, PersistenceHunter is prioritized first. PersistenceHunter source (collector/normalizer/module/detections) already exists in the repo, so T-03-04/T-03-05/T-03-06 are being completed first (tests + rules/persistence + verification), then ProcHunter (T-03-01…T-03-03), then AccountHunter (T-03-08), then T-03-07/T-03-09. T-03-07 is blocked (no scheduling-auditor code exists in the repo — see blocker in progress/agent-03.json).

- [x] **T-03-04 PersistenceHunter collector** DONE — `python -m pytest modules/persistence_hunter/tests -q`: 50 passed. Domain-aware collection (system/gui/user/other), launchctl loaded-state merge, cron/at/login-items/shell-startup/extensions/profiles, missing-tool and timeout paths recorded as errors without crashing; all fixtures synthetic.
- [x] **T-03-05 PersistenceHunter domain-aware normalization** DONE — `python -m pytest modules/persistence_hunter/tests -q`: 50 passed. Duplicate labels in the same domain flagged on both items without silent dedup; disabled service yields persistence.enabled False; all source types normalize to shared observations.
- [x] **T-03-06 PersistenceHunter detections + `rules/persistence/`** DONE — `python -m pytest modules/persistence_hunter/tests -q`: 50 passed. Six rules (`MAC-PERSIST-001…006`) load against the frozen schema and evaluate on fixtures; `MAC-PERSIST-001` (First.md §7.1 temp executable) fires; Apple-signed root-owned LaunchDaemon produces zero findings (false-positive regression).
- [x] **T-03-01 ProcHunter collector** DONE — `python -m pytest modules/proc_hunter/tests -q`: 35 passed. Full `ps`-based enumeration (PID/PPID/uid/gid/user/group/comm/args/start time/CPU/mem), executable index, code signing + notarization per unique executable; fixture, missing-tool, and timeout paths tested.
- [x] **T-03-02 ProcHunter signature & metadata normalization** DONE — `python -m pytest modules/proc_hunter/tests -q`: 35 passed. unsigned/ad-hoc/Apple-signed/Developer-ID normalized distinctly via attributes.code_signing; rules never treat unsigned as malware by itself (MAC-PROC-002 requires location + unsigned).
- [x] **T-03-03 ProcHunter detections + `rules/process/`** DONE — `python -m pytest modules/proc_hunter/tests -q`: 35 passed. Six rules MAC-PROC-001…006 (office-launched interpreter, unsigned-from-temp, Apple impersonation, root-from-user-dir, unexpected interpreter parent, ad-hoc signing) with FP notes and regression fixtures; Apple-signed Apple-named process yields zero findings.
- [x] **T-03-07 Incorporate scheduling auditor** DONE — `python -m pytest modules/persistence_hunter/tests -q`: 57 passed (50 pre-existing + 7 new integration tests). `scripts/scheduling_auditor.py` imported and invoked via `load_rule`/`evaluate` in `PersistenceHunter.run()` (read-only, gated behind `detection.enabled`). `MAC-PERSIST-SCHED-001` fires on /tmp, /var/folders, world-writable plist, and cron-from-temp entries; Apple-signed root-owned LaunchDaemon yields zero findings (no new false positives; T-03-06 regression preserved).
- [x] **T-03-08 AccountHunter** DONE — `python -m pytest modules/account_hunter/tests -q`: 45 passed. Local users (dslocal plists), admin group, SSH keys, Remote Login, login history, sudo, sessions, failed-logins; five rules MAC-ACCT-001…005 with FP regression fixtures.
- [x] **T-03-09 Module docs & sample outputs** DONE — README.md + sample_output.json for all three modules; fixtures under each module's tests/fixtures/; all three module suites pass.

## 3. Important constraints

- Read-only. No unloading LaunchAgents/Daemons, no killing processes.
- Root/Full Disk Access are optional; missing permission → `PARTIAL` + `collection_gap`, never silent success.
- Never rely on the developer's live Mac as test data.

## 4. Testing (your scope only)

```
python -m pytest modules/proc_hunter/tests -q
python -m pytest modules/persistence_hunter/tests -q
python -m pytest modules/account_hunter/tests -q
```
Run only the module you just changed. Do **not** run bare `pytest`. Do not test plan documents.

## 5. DONE marking

Set header to `DONE` when your gate tasks are DONE. Tick each task `[x] DONE — <test command + result>`. Update `progress/agent-03.json`. Do not edit phase files — agent-00 owns them.
