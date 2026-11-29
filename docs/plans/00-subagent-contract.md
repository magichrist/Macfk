# MacSOC — Universal Subagent Contract

**Applies to:** every builder agent (agent-00 through agent-10).
**Precedence:** `docs/First.md` > this contract > your agent plan file > phase files.
If this contract conflicts with an agent plan file, **this contract wins**. If it conflicts with `docs/First.md`, **stop and ask agent-00**.

---

## 1. Source of truth and change control

1. `docs/First.md` defines the product. Do not re-interpret it to justify extra features.
2. Shared contracts (`schemas/**`, `core/contracts/**`, module interface, `ModuleResult`, severity/confidence enums, rule schema) are **frozen** by agent-00. They are **read-only** for all other agents.
3. A module must **never invent its own finding/observation/evidence structure**. Import from `core.contracts`.
4. Any change to a frozen file requires agent-00 approval and an ADR in `docs/adr/`.
5. Read-only default: no automatic process kill, file deletion, LaunchAgent unload, permission change, firewall change, or network block. Ever.

---

## 2. Exclusive ownership (anti-interference)

The authoritative map is `registry/ownership.json`. Summary:

- Each agent has an **exclusive** set of paths it may create/modify/delete.
- No path is owned by two agents. Verify with `registry/ownership.json` before touching anything.
- Files outside your ownership are **read-only**, even if you think an improvement is needed. Report suggestions as blockers/notes instead.
- Your plan file (`agents/agent-NN-*.md`) and your progress file (`progress/agent-NN.json`) are owned by you — they are where you mark DONE.
- Phase files (`phases/*.md`) are owned by **agent-00 only**. Implementation agents must not edit them.

**Never do these:**
- Never run a formatter/linter that rewrites the whole repository. Scope it to your owned paths.
- Never run `git add -A` / broad commits that include other agents' in-progress files.
- Never edit `pyproject.toml` to add a dependency — request it from agent-00 (record in `progress/<agent>.json` → `requests`).

---

## 3. Dependency gates

`registry/dependencies.json` lists `depends_on` for each agent. Before starting a task whose dependency is not DONE:

1. Record a blocker in `progress/<agent>.json` (`blockers`).
2. Continue with tasks that are not blocked (reordering your own checklist is allowed — note the reorder).
3. Do **not** stub, mock, or redefine the missing dependency in a shared location. Local test doubles inside your own test directory are allowed.

---

## 4. The implementation loop (mandatory for every task)

For each task in your plan:

```
implement code (owned paths only)
        │
        ▼
add focused tests for that exact code   ← tests target implementation code, never plan docs
        │
        ▼
run ONLY your own test paths            ← never the whole suite
        │
        ▼
mark task [x] DONE with evidence        ← update plan file + progress JSON
```

A task is **not DONE** if any of these is true:
- No test was added for the code you wrote.
- Your scoped test command fails.
- You ran only pre-existing tests and added none of your own.
- You changed code outside your ownership.

---

## 5. Testing protocol (read carefully)

1. **Test code, not plans.** Tests import modules and assert behavior. Do not write tests that parse `.md` plan files, ownership JSON, or progress JSON. Plan documents are instructions, not code under test.
2. **Test only what you wrote.** Run only the test paths listed in your agent file, e.g.:
   - `pytest modules/proc_hunter/tests -q`
   - `pytest core/storage/tests -q`
   - `pytest apps/workbench/tests -q`
   - `swift test --package-path native/endpoint_security` (agent-09)
3. **Never run the bare `pytest` command** (no path). Other agents' incomplete code will fail and those failures are not yours. If you need a whole-system check, that is agent-10's job at release time.
4. **Use synthetic fixtures.** Never depend on the developer's live Mac as the test dataset. Fixtures live inside your own owned test directory (module agents) or in `tests/fixtures/` (agent-10 only).
5. **Cover the required cases** for your area: happy path, partial permissions, missing tool, malformed input, timeout, and at least one false-positive regression where detection logic exists.
6. **No live external calls in unit tests.** Opt-in integrations must be stubbed/mocked.
7. Record the exact command and result in your progress file (`tests` block).

---

## 6. DONE protocol

### 6.1 Status values

`NOT_STARTED` → `IN_PROGRESS` → `DONE` (or `BLOCKED` with a note).

### 6.2 Where to mark DONE

1. **Your plan file header:** `**Plan status:** NOT_STARTED` → `IN_PROGRESS` → `DONE`.
2. **Your task checkboxes:** `- [ ] T-01 ...` → `- [x] T-01 ... DONE — <evidence>`. Evidence = test command + one-line result.
3. **Your progress file** `progress/agent-NN.json`: update `status`, per-task `status`, `updated_at`, and `tests`.

### 6.3 Phase DONE

A phase is DONE only when **agent-00** sets `**Phase status:** DONE` in the phase file after every required agent task in `registry/phase-gates.yaml` reports DONE. Implementation agents do not mark phases DONE.

### 6.4 Definition of Done for a module (from `docs/First.md` §21)

Manifest, independent launch, shared interface, configurable options, permission requirements, collector, normalizer, standardized observations, evidence-backed findings, tests, regression fixtures, unavailable-permission handling, missing-tool handling, user docs, sample output, no unauthorized modification.

---

## 7. Shared runtime rules (all code)

- Python 3.12+, Pydantic models, YAML config, SQLite with migrations + WAL + foreign keys.
- Async orchestration with `asyncio`; snapshot modules must not block the TUI.
- Subprocess execution: **argument arrays only**, never `shell=True`, always timeout, cap output size, validate executable path, preserve exit code, record tool version, redact secrets in displayed output.
- Timestamps stored UTC; original timezone/context retained where needed.
- A module that cannot inspect a protected resource returns `PARTIAL` with an explicit `collection_gap` — never silent success with incomplete coverage.
- Severity (INFO/LOW/MEDIUM/HIGH/CRITICAL) and confidence (LOW/MEDIUM/HIGH) are separate dimensions; confidence is not a probability.
- Detection rules are declarative YAML (versioned). No executable Python inside external rule files.
- Never store passwords, tokens, cookies, or auth secrets in the database. Credentials go to macOS Keychain.
- External threat-intel lookups are opt-in; hash-only by default; never auto-upload user files; log every enrichment operation.

---

## 8. Escalation

If you need a contract change, a new shared dependency, or clarification:
1. Add an entry to `requests` or `blockers` in your progress file.
2. Continue any unblocked work.
3. agent-00 reviews and, if accepted, records an ADR and updates the frozen contract for everyone simultaneously.

Do not resolve ambiguity by editing a shared file.
