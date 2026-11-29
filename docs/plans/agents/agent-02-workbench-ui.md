# Agent 02 — Workbench UI

**Plan status:** DONE
**Agent ID:** `agent-02`
**Phases:** 1
**Source:** `docs/First.md` §2 (Layer B), §10, §15 (Agent 2), §18

## 0. MANDATORY WORKING RULES (apply to every task)

- **Own your lane.** Only create/modify files under `apps/workbench/**` plus this file and `progress/agent-02.json`. Core, modules, and `tests/**` are read-only.
- **Implement → add tests → DONE.** After finishing any unit of work, immediately add focused tests for the code you just wrote. A task is not DONE without its own passing tests.
- **Test code, not plans.** Tests import and exercise implementation code (widgets, screens, state). **Never write a test that reads or validates `.md` plan files, ownership JSON, or progress JSON.**
- **Test only what you wrote.** Run only `apps/workbench/tests`. **Never run bare `pytest`** — other agents' code is incomplete and their failures are not yours.
- **Mark DONE in files.** Update the `**Plan status:**` header, tick checkboxes to `[x] DONE — <evidence>`, and update `progress/agent-02.json`. Phase files are owned by agent-00 — report DONE in your own files; agent-00 flips the phase.

## Exclusive ownership

`apps/workbench/**`, this file, `progress/agent-02.json`.

**Read-only:** `core/**`, `core/contracts/**`, all `modules/**`, `tests/**`.

## Read-only dependencies

agent-01 tasks T-01-01, T-01-03, T-01-07, T-01-09 (module manager, permission context, findings, reporting interfaces). Consume shared APIs only. Do **not** import internal collector functions from modules.

---

## 1. Scope

Build the keyboard-driven Textual TUI. The UI presents and coordinates tools; it must **not** implement any security collection logic.

## 2. Task checklist

- [x] **T-02-01 Application shell & keybindings** — App class, global key map, command palette, focus management, CSS. `keybindings.py` documents every binding. Acceptance: app starts, quits, and navigates without mouse. DONE — `python -m pytest apps/workbench/tests/test_app.py -q` → 5 passed (bindings wired, start/quit/switch without mouse, header+footer present).
- [x] **T-02-02 Overview screen** — macOS version, hardware architecture, last assessment, security posture, high-priority findings, monitoring status, module counts, modules requiring permissions. Acceptance: renders from mocked core APIs; shows partial/no-data states honestly. DONE — `python -m pytest apps/workbench/tests/test_overview.py -q` → 5 passed (host info, high-priority findings, modules needing permissions, honest empty state).
- [x] **T-02-03 Tools catalog screen** — Searchable module catalog: name, description, status, last execution, required permissions, output summary. Acceptance: search/filter works; launching a tool calls module manager API only. DONE — `python -m pytest apps/workbench/tests/test_tools.py -q` → 4 passed (catalog list, search filter, launch via run_module, blocked when unhealthy).
- [x] **T-02-04 Findings list & detail screen** — Search/sort/filter by severity, confidence, module, first/last seen, status. Detail shows explanation, rule id, severity, confidence, evidence, related items, recommended steps, references. Acceptance: selecting a finding renders full detail from shared contract fields. DONE — `python -m pytest apps/workbench/tests/test_findings.py -q` → 6 passed (list fields, severity/status/search filters, detail contract fields, status cycle).
- [x] **T-02-05 Timeline screen** — Chronological correlated events; time/source/process/user filters; related-event navigation; export. Acceptance: filters compose; empty result is explained, not blank. DONE — `python -m pytest apps/workbench/tests/test_timeline.py -q` → 5 passed (chronological list, composed filters, time-range, explained empty, CSV export via reporting engine).
- [x] **T-02-06 Evidence screen** — Browse, verify hashes, view collection metadata, export selection, link to findings, review collection errors. Acceptance: hash-mismatch state visible; calls evidence manager API only. DONE — `python -m pytest apps/workbench/tests/test_evidence.py -q` → 4 passed (list with integrity, tampered state visible, verify via evidence manager API, export selection).
- [x] **T-02-07 Reports screen** — List/generate/export report types from First.md §4.7. Acceptance: export request delegates to reporting engine. DONE — `python -m pytest apps/workbench/tests/test_reports.py -q` → 2 passed (all 8 report types listed, generate delegates to build_report).
- [x] **T-02-08 Search/filter infrastructure** — Reusable filtering/sorting helpers shared by screens. Acceptance: tested independently with synthetic view models. DONE — `python -m pytest apps/workbench/tests/test_filters.py -q` → 6 passed (search, enum, contains, time range, sort by severity, composed filters).
- [x] **T-02-09 Settings screen** — Local-only settings, permission explanations, retention config view, opt-in toggles clearly marked. Acceptance: no setting silently enables external uploads. DONE — `python -m pytest apps/workbench/tests/test_settings.py -q` → 3 passed (local-first hint, threat-intel opt-in off by default, retention config view, permission table).
- [x] **T-02-10 Non-blocking module execution** — Trigger and track module runs via async core APIs with progress display; UI remains responsive. Acceptance: a simulated slow module does not freeze the TUI; cancellation works. DONE — `python -m pytest apps/workbench/tests/test_execution.py -q` → 2 passed (slow module doesn't freeze TUI, cancellation works via cancel_module).

## 3. Accessibility

Keyboard reachable everywhere, visible focus, readable contrast, no color-only severity encoding (pair with icon/text). Record considerations in `apps/workbench/README.md`.

## 4. Testing (your scope only)

```
python -m pytest apps/workbench/tests -q
```
Use Textual's test pilot / synthetic view models. Mock all core APIs. Do **not** run bare `pytest`. Do not test plan documents.

## 5. DONE marking

Set header to `DONE` when all tasks are DONE. Tick each task `[x] DONE — <test command + result>`. Update `progress/agent-02.json`. Do not edit phase files — agent-00 owns them.
