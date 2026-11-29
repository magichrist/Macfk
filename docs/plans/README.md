# MacSOC — Implementation Plan Index (Subagent Entry Point)

This directory is the **execution breakdown** of `docs/First.md`.
`docs/First.md` remains the **source of truth for product scope and design intent**.
These files turn it into independently assignable, conflict-free work packages for
concurrent builder subagents.

> **Read this file first, then `00-subagent-contract.md`, then only your own agent file.**

---

## 1. How a subagent uses these plans

1. Open `00-subagent-contract.md`. It is mandatory for every agent.
2. Find your assigned file in `agents/` (e.g. `agents/agent-03-process-persistence-accounts.md`).
3. Check the **Read-only dependencies** section. If a dependency is not DONE, **stop and report a blocker** instead of inventing a substitute contract.
4. Work **only** on files you exclusively own (see `registry/ownership.json`).
5. For every task you finish: **add focused tests → run only your tests → mark the task DONE** in your own plan file and in `progress/<your-agent>.json`.
6. Never modify another agent's plan file, progress file, or owned directory.

### The five non-negotiable rules

| # | Rule |
|---|------|
| 1 | **Own your lane.** Never edit a file you do not exclusively own. Shared contracts are frozen and read-only. |
| 2 | **Implement → test → DONE.** A task is not DONE until you wrote tests for the code you just wrote and they pass. |
| 3 | **Test code, not plans.** Tests import and exercise implementation code. Never write a test that reads/validates `.md` or plan documents. |
| 4 | **Test only your own scope.** Run only your own test paths (given in your agent file). **Never run the full suite** while other agents are still working — their code is incomplete and their failures are not yours. |
| 5 | **Mark DONE visibly.** Update the status header, tick the task checkbox with `[x] DONE`, and update your `progress/<agent>.json`. |

---

## 2. Plan map

### contracts

| File | Purpose |
|------|---------|
| `00-subagent-contract.md` | Universal working rules, ownership protocol, testing protocol, DONE protocol, escalation. |
| `registry/ownership.json` | Machine-readable exclusive ownership map (no file has two owners). |
| `registry/dependencies.json` | Machine-readable agent dependency graph and phase membership. |
| `registry/phase-gates.yaml` | Phase acceptance gates: what must be DONE before a phase is DONE. |
| `registry/progress.template.json` | Schema for per-agent progress files. |
| `progress/agent-NN.json` | Live progress record — each agent owns exactly one of these. |

### agent work packages

| File | Owner | Scope | Phases |
|------|-------|-------|--------|
| `agents/agent-00-architecture.md` | agent-00 | Frozen contracts, schemas, ADRs, integration lead | 0, 4, 5 |
| `agents/agent-01-core-platform.md` | agent-01 | Module manager, execution, storage, detection, evidence, reporting | 0, 1, 3 |
| `agents/agent-02-workbench-ui.md` | agent-02 | Textual TUI workbench + launcher UI | 1 |
| `agents/agent-03-process-persistence-accounts.md` | agent-03 | ProcHunter, PersistenceHunter, AccountHunter | 1, 2 |
| `agents/agent-04-network-log-device.md` | agent-04 | NetHunter, LogHunter, DeviceHunter | 1, 2 |
| `agents/agent-05-malware-file-browser.md` | agent-05 | MalwareHunter, FileHunter, BrowserHunter | 1, 2 |
| `agents/agent-06-config-privacy-extensions.md` | agent-06 | SystemProfiler, PrivacyHunter, HardeningAudit, ExtensionHunter | 1, 2 |
| `agents/agent-07-vuln-intel-baseline.md` | agent-07 | VulnHunter, Threat Intel, Baseline Engine, correlation rules | 2, 5 |
| `agents/agent-08-dfir-monitoring.md` | agent-08 | ForensicKit, DataGuard, FSEvents monitoring | 3 |
| `agents/agent-09-native-macos.md` | agent-09 | Swift native components, external tool adapters | 0 (research), 4 |
| `agents/agent-10-qa-security.md` | agent-10 | Cross-cutting test suite, security review, release docs | all (validation) |

### phase plans

| File | Phase | Gate owner |
|------|-------|------------|
| `phases/phase-0-foundation.md` | Architecture & contracts | agent-00 |
| `phases/phase-1-workbench-snapshot.md` | Core workbench + 8 snapshot modules | agent-00 |
| `phases/phase-2-extended-investigation.md` | Extended modules, intel, timeline | agent-00 |
| `phases/phase-3-behavioral-monitoring.md` | DataGuard, ForensicKit, FSEvents | agent-00 |
| `phases/phase-4-native-endpoint-security.md` | Swift system extension | agent-00 |
| `phases/phase-5-advanced-soc.md` | Advanced correlation, release | agent-00 |

> Phase files are **read-only for implementation agents**. Only agent-00 updates phase status, after all contributing agents report their tasks DONE. This prevents concurrent writes to a shared file.

---

## 3. Execution order (critical path)

```
agent-00 (freeze contracts) ──► agent-01 (core platform) ──► module/UI agents (03–08)
        │                                                        │
        ├──► agent-09 (native track, independent of core)         │
        └──► agent-10 (test harness) ─────────────────────────────┘ (validation)
```

- **agent-00 must finish Phase 0 contracts before any other agent writes production code.**
- agent-09 is a separate track and must never block the Python-only MVP.
- agent-10 validates; it does not implement product features.

---

## 4. Conflict-avoidance at a glance

- `schemas/**`, `core/contracts/**`, `pyproject.toml`, `ARCHITECTURE.md` → **frozen by agent-00, read-only for everyone else.**
- Each module agent owns its module directory **and** its rule subdirectory and its own test subtree.
- Shared top-level `tests/**` belongs to agent-10 only; module agents use their own `modules/<name>/tests/`.
- No agent runs `pytest` with no path argument.

---

## 5. If something is unclear

Do **not** silently change a shared contract, invent a new finding shape, or edit a file you do not own.
Record a blocker in your `progress/<agent>.json` (`blockers` array) and in your plan file, then continue with any task that is not blocked.
agent-00 adjudicates interface changes and records them as an ADR in `docs/adr/`.
