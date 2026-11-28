# Contributing to MacSOC

MacSOC is built by concurrent subagents with **exclusive path ownership**.
Read `docs/First.md` (product source of truth), `docs/plans/00-subagent-contract.md`
(mandatory working rules), and `docs/plans/registry/ownership.json` (authoritative
ownership map) before touching anything.

## 1. Ownership

Each agent owns an exclusive set of paths (see `registry/ownership.json`). Files
outside your ownership are **read-only** — even for improvements. Report
suggestions as blockers/notes in your `progress/agent-NN.json`.

Agent-00 owns the frozen shared files: `pyproject.toml`, `schemas/**`,
`core/contracts/**`, `core/__init__.py`, `ARCHITECTURE.md`, `CONTRIBUTING.md`,
`LICENSE`, `docs/adr/**`, `docs/architecture/**`, `scripts/**`, `docs/plans/**`.
No path is owned by two agents.

Never run a formatter/linter that rewrites the whole repository; scope it to
your owned paths. Never run `git add -A` / broad commits that include other
agents' in-progress files.

## 2. Branch convention

```
feature/agent-NN-short-description
```

Example: `feature/agent-03-persistence-hunter`. Deliver independently mergeable
work on feature branches; agent-00 controls merges and compatibility.

## 3. DONE protocol (per task)

```
implement code (owned paths only)
        │
        ▼
add focused tests for that exact code
        │
        ▼
run ONLY your own test paths
        │
        ▼
mark task [x] DONE with evidence
```

A task is **not DONE** unless you added tests for the code you wrote, your
scoped test command passes, and you changed nothing outside your ownership.

### Where to mark DONE

1. Your plan file header: `**Plan status:** IN_PROGRESS → DONE`.
2. Each task checkbox: `- [x] T-NN ... DONE — <test command + result>`.
3. Your progress file `progress/agent-NN.json`: update `status`, per-task
   `status`, `updated_at`, and `tests`.

## 4. Testing

Tests target implementation code — never `.md` plan files, `ownership.json`,
or progress JSON. Run only your own test paths; never bare `pytest`.

```sh
scripts/test.sh <path>          # e.g. scripts/test.sh core/contracts/
scripts/test.sh core/contracts/tests/test_schemas.py
scripts/lint.sh                 # lint only the scripts you own
```

`scripts/test.sh` requires an explicit path and refuses to run on `.` (the
whole repository) while other agents' code is incomplete.

## 5. Contract changes

Shared contracts (`schemas/**`, `core/contracts/**`) are frozen by agent-00.
Any change requires agent-00 approval and an ADR in `docs/adr/`. Do not resolve
ambiguity by editing a shared file — record a request/blocker in your progress
file instead.

## 6. Local setup

```sh
scripts/dev_setup.sh
```

This creates `.venv` and installs the package with dev dependencies.
