# Agent 04 — Network, Log and Device Investigation

**Plan status:** DONE
**Agent ID:** `agent-04`
**Phases:** 1, 2
**Source:** `docs/First.md` §3 (Modules 03, 09, 12), §8.5, §17, §23

## 0. MANDATORY WORKING RULES (apply to every task)

- **Own your lane.** Only create/modify the three module directories, `rules/network/**`, this file, and `progress/agent-04.json`. Everything else is read-only.
- **Implement → add tests → DONE.** After finishing any unit of work, immediately add focused tests for the code you just wrote. A task is not DONE without its own passing tests.
- **Test code, not plans.** Tests import and exercise implementation code and rule evaluation. **Never write a test that reads or validates `.md` plan files, ownership JSON, or progress JSON.**
- **Test only what you wrote.** Run only your own module test paths listed in §4. **Never run bare `pytest`** — other agents' code is incomplete and their failures are not yours.
- **Mark DONE in files.** Update the `**Plan status:**` header, tick checkboxes to `[x] DONE — <evidence>`, and update `progress/agent-04.json`. Phase files are owned by agent-00 — report DONE in your own files; agent-00 flips the phase.

## Exclusive ownership

`modules/net_hunter/**`, `modules/log_hunter/**`, `modules/device_hunter/**`, `rules/network/**`, this file, `progress/agent-04.json`.

**Read-only:** `core/contracts/**`, `core/detection/**`, `core/findings/**`, `schemas/**`, other modules/rules.

## Read-only dependencies

agent-01 T-01-01, -02, -05, -06, -07, -10 (module manager, execution, normalization, storage, findings, detection engine).

---

## 1. Scope

Three independent modules. Priority from First.md §23: **NetHunter, then LogHunter**; DeviceHunter in Phase 2. Use the standard per-module layout (`manifest.yaml`, `module.py`, `collector.py`, `normalizer.py`, `detections.py`, `models.py`, `config.yaml`, `tests/`, `README.md`, sample output).

## 2. Task checklist

- [x] **T-04-01 NetHunter socket collection** — DONE — `python -m pytest modules/net_hunter/tests -q` → 34 passed. Fixed `SocketRecord.local_address` to allow `None` for wildcard listeners; synthetic `lsof` fixtures parsed, PID/process-name attribution asserted, snapshot limitation stated in README.md.
- [x] **T-04-02 NetHunter configuration collection** — DONE — `python -m pytest modules/net_hunter/tests -q` → 34 passed. `test_collect_network_config_missing_tool_partial_gap` verifies DNS unavailability returns empty resolvers + `dns_resolvers` gap (PARTIAL path).
- [x] **T-04-03 NetHunter detections + `rules/network/`** — DONE — `python -m pytest modules/net_hunter/tests -q` → 34 passed. `MAC-NET-001` fires on `lsof_suspicious_destination.txt` fixture; `test_benign_localhost_does_not_fire_suspicious_rule` + allowlist suppression verified; `MAC-NET-002` listener rule fires only above port 49151.
- [x] **T-04-04 LogHunter Unified Log collection** — DONE — `python -m pytest modules/log_hunter/tests -q` → 30 passed. `log show`-style collection with custom predicates, time-range/process/subsystem/event-type filters, fixture-based offline mode; missing-fixture path returns `unified_log_fixture` gap (PARTIAL).
- [x] **T-04-05 LogHunter normalization & detections** — DONE — `python -m pytest modules/log_hunter/tests -q` → 30 passed. `log_event` observations mirror the shared `Event` schema with `process_identity` (PID + start-time); `record_to_event` validates against `event.schema.json`; detections fire for repeated auth failures (MAC-LOG-REPEATED_AUTH_FAILURES), unexpected service activation (MAC-LOG-UNEXPECTED_SERVICE_ACTIVATION), sudo/ssh/exec/launchd/tcc/xprotect/crash, with allowlist suppression of known-good launchd labels.
- [x] **T-04-06 DeviceHunter** — DONE — `python -m pytest modules/device_hunter/tests -q` → 21 passed. USB/storage/Bluetooth/pairing inventory; `MAC-DEV-UNKNOWN_USB_STORAGE` fires on unknown fixture storage and is suppressed for known-good; module is read-only (no auto-block/eject) per README.
- [x] **T-04-07 Docs, fixtures & event adapters** — DONE — README.md + synthetic `sample_output/` for net_hunter, log_hunter and device_hunter; all fixtures synthetic (JSONL/JSON); log_hunter `record_to_event` event adapter validates against `schemas/event.schema.json`; no live Mac dependency anywhere.

## 3. Important constraints

- Snapshot socket enumeration is **not** continuous network surveillance. Never claim packet-level or DNS visibility from socket snapshots.
- No packet capture integration here (belongs to native/other tools track).
- Read-only; no firewall changes. External reputation lookups are opt-in and mocked in tests.

## 4. Testing (your scope only)

```
python -m pytest modules/net_hunter/tests -q
python -m pytest modules/log_hunter/tests -q
python -m pytest modules/device_hunter/tests -q
```
Run only the module you just changed. Do **not** run bare `pytest`. Do not test plan documents.

## 5. DONE marking

Set header to `DONE` when your gate tasks are DONE. Tick each task `[x] DONE — <test command + result>`. Update `progress/agent-04.json`. Do not edit phase files — agent-00 owns them.
