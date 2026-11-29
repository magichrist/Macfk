# MacSOC UX Redesign — Implementation Plan

**Source of truth:** `docs/ux-redesign-spec.md`  
**Scope:** CLI + TUI interaction model only. Modules, engine, database, collectors unchanged.  
**Method:** Incremental, one phase at a time. Keep the repository stable and all tests green after every phase.

---

## 0. How to use this plan

Each phase below lists:
- **Objective** — what the phase delivers.
- **Tasks** — concrete, ordered work items.
- **Verification** — how to confirm the phase is complete (tests + manual checks).
- **Acceptance gate** — must pass before starting the next phase.

Do not start phase N+1 until phase N's acceptance gate passes and tests are green.

---

## Phase 0 — Discovery & Inventory

**Objective:** Document the current CLI/TUI architecture so the redesign preserves working functionality and integration points.

### Tasks
- [ ] Inventory all existing CLI commands (`macfk.cli:main` subcommands: `modules`, `run`, `validate`, `doctor`, `findings`, `evidence`, `reports`, `config`, `tui`).
- [ ] Inventory all Textual screens (`apps/workbench/screens/`): Overview, Tools, Findings, Timeline, Evidence, Reports, Settings.
- [ ] Inventory all widgets (`apps/workbench/widgets/common.py`) and the app shell (`apps/workbench/app.py`).
- [ ] Inventory state management (`apps/workbench/state/app_state.py`) and the CoreAPI protocol (`apps/workbench/api/protocol.py`).
- [ ] Document the shared contracts used (`core/contracts/models.py`, `core/contracts/enums.py`, `ModuleDescriptorView`).
- [ ] Produce a functional inventory: what works, what is broken, what is dead code.
- [ ] Run the full test suite and record the baseline (should be green except pre-existing doc-existence failures).

### Verification
- A written inventory exists in the repo (can be a section of this plan or a separate note).
- Full test suite runs and baseline is recorded.

### Acceptance gate
- Baseline test result recorded; current architecture documented.

---

## Phase 1 — CLI Redesign

**Objective:** Replace the module-ID-exposing CLI with an activity-oriented command hierarchy.

### Tasks
- [ ] Design the new command tree (`scan`, `hunt`, `inspect`, `monitor`, `collect`, `findings`, `cases`, `report`, `tools`, `config`, `doctor`) in `macfk/cli.py` (or a new `macfk/commands/` package).
- [ ] Map each new command to existing module IDs internally (e.g. `scan host` → `system_profiler` + `hardening_audit`; `hunt persistence` → `persistence_hunter`). This mapping is internal; the user never sees module IDs.
- [ ] Implement consistent argument flags (`--since`, `--severity`, `--module`, `--case`, `--format`, `--all-users`).
- [ ] Implement output modes: human-readable (default), `--format json`, `--format jsonl`.
- [ ] Progress on stderr; structured results on stdout.
- [ ] Meaningful exit codes (0/1/2/130).
- [ ] Rich `--help` with examples for every command and subcommand.
- [ ] Shell completion (bash/zsh/fish).
- [ ] Read-only by default; missing permissions produce a clear error, not silent skip.
- [ ] Keep the old commands working during transition (backwards compatibility where practical), but new vocabulary is primary.

### Verification
- `macfk --help` shows the new command tree.
- `macfk scan host --help` shows examples.
- `macfk hunt persistence --format json` returns machine-readable output.
- Exit codes behave correctly on success/error/usage.
- Existing module execution still works through the new CLI commands.

### Acceptance gate
- All CLI commands functional with help, completion, JSON/JSONL output, and correct exit codes.
- CLI tests added and passing.

---

## Phase 2 — TUI Shell & Navigation

**Objective:** Replace the seven disconnected numbered screens with one persistent application shell.

### Tasks
- [ ] Redesign `apps/workbench/app.py` as a persistent shell: header, left workspace rail, secondary operations rail, main content region, detail panel, footer.
- [ ] Remove numeric `1-7` as primary navigation; implement `j/k` (down/up), `h/l` (between panels), `Enter` (open), `Esc` (back), `Tab` (next focus).
- [ ] Implement the six primary areas as views within the shell: Overview, Investigations, Findings, Timeline, Evidence, Tools.
- [ ] Settings accessible from command palette or secondary nav (not a top-level numbered screen).
- [ ] Header shows: app name, LOCAL · macOS · arch · READ ONLY, open findings count, active monitors count.
- [ ] Footer shows keyboard hints and status line.
- [ ] Consistent spacing, visual hierarchy, table layouts, focus indicators.
- [ ] Palette: structural pink, amber focus, no blue (retain `macfk/design.py` + `apps/workbench/design.py` direction).
- [ ] Responsive to terminal resizing.

### Verification
- App launches into the shell with the workspace rail visible.
- `j/k` moves selection; `h/l` moves between panels; `Enter` opens; `Esc` goes back.
- Switching between the six areas works without mouse.
- Footer shows current view and key hints.
- No seven separate disconnected screens.

### Acceptance gate
- TUI shell renders; keyboard navigation between all six areas works; focus indicators visible; tests for navigation pass.

---

## Phase 3 — Command Palette

**Objective:** Global fuzzy-searchable command palette invoked by `:`.

### Tasks
- [ ] Implement a global command palette overlay (`:`).
- [ ] Fuzzy search over: navigation targets, tools, modules, investigation commands, finding filters.
- [ ] Support commands: `:scan host`, `:hunt persistence`, `:inspect process 1234`, `:collect triage`, `:findings severity:high`, `:open CASE-001`.
- [ ] Command suggestions and fuzzy matching.
- [ ] Palette must not bypass module permissions or execution controls (all execution goes through `CoreAPI.run_module` / `can_launch`).
- [ ] `Esc` closes the palette; `Enter` executes the selected command.

### Verification
- `:` opens the palette; fuzzy filtering works as you type.
- Selecting a command executes it (navigation or module run).
- Permission checks still apply when executing a module from the palette.

### Acceptance gate
- Command palette functional with fuzzy search, suggestions, and permission-respecting execution; palette tests pass.

---

## Phase 4 — Investigation Workspace

**Objective:** The heart of MacSOC — investigate a single entity and traverse its relationships without losing context.

### Tasks
- [ ] Create an investigation context object: selected entity + related entities (files, connections, persistence, users, events, findings, evidence references).
- [ ] Build the investigation workspace view with tabs/sections: Overview, Tree, Files, Network, Persistence, Logs.
- [ ] Example: selecting a process shows PID, user, path, signature status, parent/child processes, open files, network connections, related LaunchAgents, related findings, evidence (SHA256, code-signature, arguments, timestamps).
- [ ] Actions: Inspect executable, Inspect parent, Inspect network connections, Find related persistence, Add to investigation.
- [ ] Navigating to a related entity (e.g. from process → file → network connection) preserves the investigation context (breadcrumb or context stack).
- [ ] All data comes from real module results / CoreAPI; no static sample data.

### Verification
- Selecting a process opens the investigation workspace with real data.
- Traversing to a related entity keeps context intact.
- Evidence panel shows hashes and integrity status.
- Empty/investigation-not-started state explains what to do.

### Acceptance gate
- Investigation workspace functional for at least one entity type (process); context preservation across entity traversal verified; tests pass.

---

## Phase 5 — Findings, Timeline, Evidence, Tools

**Objective:** Make the remaining five primary areas fully functional.

### Tasks
#### Findings
- [ ] Analyst-oriented alert queue: severity, confidence, evidence, relationships, investigation status (new → triaged → ...).
- [ ] Filter by severity/module/status/search.
- [ ] Selecting a finding opens its detail with evidence references.

#### Timeline
- [ ] Correlated events across processes, files, users, network, persistence, logs.
- [ ] Filter by source/process/user/time range/search.

#### Evidence
- [ ] Evidence browser: hashes (SHA-256), source metadata, collection history, integrity status, export.
- [ ] Verify evidence hash action.

#### Tools
- [ ] Searchable tool catalog grouped by: Processes, Network, Malware, Persistence, Privacy, Forensics, System Security.
- [ ] Tool info shows description, permissions required, status, last execution.
- [ ] Launch tool from catalog (uses shared execution engine; progress shown).

### Verification
- Findings list filters real data; finding detail shows evidence.
- Timeline displays correlated events.
- Evidence browser shows hash/integrity; verify action works.
- Tools catalog lists all modules grouped; launching a tool runs it and shows progress.

### Acceptance gate
- All five areas functional with real data, search/filter, and empty states; tests pass.

---

## Phase 6 — Testing & Acceptance

**Objective:** Lock in quality with tests across CLI and TUI.

### Tasks
- [ ] CLI command tests (every command + subcommand; help, output formats, exit codes).
- [ ] TUI navigation tests (workspace switching, panel navigation, focus).
- [ ] Keyboard interaction tests (`j/k/h/l/Enter/Esc//`/`:/?/Tab`).
- [ ] Responsive terminal-size tests.
- [ ] Command palette tests (fuzzy search, suggestions, execution, permission enforcement).
- [ ] Search tests (filtering actual data).
- [ ] Investigation-context tests (entity traversal, context preservation).
- [ ] Module execution integration tests (launch from TUI and CLI).
- [ ] Empty and error state tests.
- [ ] Run full suite; ensure green.

### Verification
- Full test suite green (excluding pre-existing doc-existence failures that were present before this redesign).
- Manual acceptance checklist from `docs/ux-redesign-spec.md` §8 passes.

### Acceptance gate
- All 10 acceptance criteria in the spec are met; full test suite green.

---

## Risks & Dependencies

| Risk | Mitigation |
|------|------------|
| TUI shell rewrite breaks existing screen tests | Rewrite tests alongside screens; keep one phase at a time. |
| Command palette bypasses permissions | Route all palette execution through `CoreAPI.can_launch` / `run_module`. |
| Losing investigation context when switching areas | Persist context in `AppState`; restore on return. |
| Terminal too small for side rails | Collapse rails on narrow terminals; responsive layout tests. |
| Existing `macfk` muscle memory (`macfk run proc_hunter`) breaks | Keep old commands as deprecated aliases during transition; document new vocabulary. |

---

## Definition of Done

The redesign is complete when all 10 acceptance criteria in `docs/ux-redesign-spec.md` §8 are satisfied and the full test suite is green. Do not add new security modules during this task.
