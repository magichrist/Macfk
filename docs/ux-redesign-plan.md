# MacSOC UX Redesign — Implementation Plan

**Objective:** Completely redesign the CLI and TUI interaction model so MacSOC
feels like a professional SOC analyst workbench instead of a module launcher
with a collection of screens.

**Status:** Planned (not yet implemented)

**Guiding principle:** This is a redesign, not a cosmetic refinement. The
investigation workspace becomes the heart of MacSOC. Dashboards tell analysts
that something happened; investigation workspaces let them determine what
happened, how it happened, and what evidence supports that conclusion.

---

## 1. Current state — functional inventory (to preserve)

Before changing anything, the following existing functionality must be
identified, documented, and preserved (or explicitly migrated):

### 1.1 CLI (`macfk.cli`, deleted from working tree but tracked in git)

Commands: `tui`, `modules`/`list`, `run <module-id>`, `validate`, `doctor`,
`findings [id]`, `evidence [id]`, `report [type]`, `config`, `--version`.

Key behaviors:
- Human-readable tables on stdout by default; `--json`/`--csv`/`--plain`/`-f`
  are opt-in machine formats.
- Status/progress/headers go to stderr; pure data on stdout.
- Global output flags work before OR after the subcommand.
- Meaningful exit codes (`0`, `1`, `2`, `3`).
- Close-match suggestions for unknown modules.
- `--no-color`, `NO_COLOR`, non-TTY suppress ANSI.
- Internal module IDs (`proc_hunter`, `net_hunter`, ...) are exposed directly.

### 1.2 TUI (`apps/workbench/`)

Screens: Overview, Tools, Findings, Timeline, Evidence, Reports, Settings
(7 views, switched by numeric keys `1`–`7`).

- `AppState` + `CoreAPI` protocol (`MacSOCCoreAPI` production adapter).
- `ModuleDescriptorView`, keybindings, palette (`design.py`), output renderer
  (`output.py`).
- Shared filtering/sorting helpers (`filters.py`).
- Synthetic `FakeCoreAPI` test double with deterministic fixtures.

### 1.3 Core (must NOT be rewritten unless a UX integration issue requires it)

- `core/module_manager/manager.py` — module discovery, `can_launch`, `run`.
- `core/execution/engine.py` — shared execution engine, cancellation.
- `core/findings/finding_manager.py` — findings CRUD + status transitions.
- `core/evidence/evidence_manager.py` — evidence CRUD + hash verification.
- `core/reporting/engine.py` — report build + export (JSON/JSONL/MD/HTML/CSV).
- `core/storage/database.py` — SQLite durability.
- `core/contracts/models.py` — `Finding`, `Evidence`, `Observation`, `ModuleResult`, `CollectionGap`.
- `core/contracts/enums.py` — `Severity`, `Confidence`, `ModuleStatus`, `IntegrityStatus`.
- `core/contracts/protocol.py` — `SecurityModule` protocol.
- 16 modules under `modules/` (ProcHunter, NetHunter, MalwareHunter,
  PersistenceHunter, etc.) with `manifest.yaml`.

### 1.4 What must NOT change during this task

- The module engine, detection engine, database schema, and module collectors.
- Internal module IDs remain valid for backwards compatibility where practical.
- No new security modules are added.
- Existing contracts (`SecurityModule`, `ModuleResult`, `Finding`, `Evidence`)
  continue to work.

---

## 2. Phase 1 — CLI redesign

### 2.1 Command hierarchy (analyst-oriented)

```
macfk
├── scan          Host security assessment
│   ├── host      General host security assessment
│   ├── processes Process inventory & anomalies
│   ├── network   Network connections & listeners
│   ├── persistence Persistence mechanisms (launch agents, etc.)
│   └── security  System security posture (hardening, extensions)
├── hunt          Targeted threat hunting
│   ├── malware   Malware indicators & suspicious binaries
│   ├── persistence Persistence across all users
│   ├── network   Network connections over a time window
│   ├── processes Suspicious process behavior
│   └── suspicious-files Unsigned / unusual files
├── inspect       Deep-dive on a single entity
│   ├── process <pid|name>     Process investigation
│   ├── file <path>            File / executable investigation
│   ├── connection <addr:port> Network connection investigation
│   ├── application <name>     Application investigation
│   ├── extension <id>         Browser / system extension investigation
│   └── user <name>            User account investigation
├── monitor       Live monitoring (read-only)
│   ├── processes Process creation/termination
│   ├── network   New connections & listeners
│   └── filesystem File system changes
├── collect       Incident-response artifact collection
│   ├── triage    Quick triage bundle (--case)
│   ├── logs      Log collection
│   └── forensic  Full forensic collection (--case)
├── findings      Analyst alert queue
│   ├── list      List findings (--severity, --status, --module, --search)
│   ├── show <id> Full finding detail with evidence
│   └── search    Free-text search across findings
├── cases         Investigation cases
│   ├── create    Create a new case
│   ├── list      List cases
│   ├── open <id> Open a case for investigation
│   └── export <id> Export case artifacts
├── report        Investigation reports
│   ├── host      Host posture report
│   ├── security  Security assessment report
│   ├── incident  Incident report (<case-id>)
│   └── forensic  Forensic collection report (<case-id>)
│       --format html|json|jsonl|markdown|csv
├── tools         Tool catalog (module capabilities)
│   ├── list      List all tools grouped by category
│   ├── info <id> Tool detail (permissions, description, output)
│   └── doctor    Health check: modules, DB, permissions
└── config        Effective paths & palette (no secrets)
```

### 2.2 Backwards compatibility

Keep the old command vocabulary working where practical (aliases), but emit a
deprecation hint pointing to the new command:
- `macfk modules` → `macfk tools list` (alias)
- `macfk run proc_hunter` → `macfk inspect process` / `macfk hunt processes`
  (alias + hint)
- `macfk findings` → `macfk findings list` (alias)
- `macfk evidence` → kept as-is (read-only evidence browse)
- `macfk reports` → `macfk report` (alias)
- `macfk doctor` → `macfk tools doctor` (alias)
- `macfk config` → kept as-is
- `macfk tui` → kept as-is (launch TUI)

### 2.3 CLI design requirements (all must be met)

| Requirement | Specification |
|-------------|---------------|
| Excellent `--help` | Every command has a help string + a `## Examples` section with concrete invocations. |
| Consistent argument naming | `--severity`, `--status`, `--module`, `--source`, `--search`, `--since`, `--until`, `--limit`, `--format`, `--output`, `--case`, `--all-users`. |
| Shell completion | Typer/bash/zsh/fish completion registered via `typer` completion. |
| JSON output | `--json` produces pure JSON on stdout. |
| JSONL output | `--jsonl` produces newline-delimited JSON on stdout (for streams/findings). |
| Human-readable output | Default table output for humans. |
| Progress on stderr | Execution progress and status messages on stderr only. |
| Structured results on stdout | Machine-readable results only on stdout. |
| Meaningful exit codes | `0` success, `1` error, `2` invalid usage, `3` command/run failed, `4` not found. |
| Explicit collection scope | Every scan/hunt/collect command declares scope (`--host`, `--all-users`, `--since`, `--path`) and confirms read-only intent. |
| No unexpected privilege elevation | No command elevates privileges silently; required-but-missing permissions are reported as explicit scope limitations. |
| No destructive commands | No kill, delete, quarantine, or remediation commands exist in the CLI. |

### 2.4 CLI output contract

- `macfk <cmd>` → human table on stdout, headers/summaries on stderr.
- `macfk <cmd> --json` → pure JSON array/object on stdout, nothing on stderr.
- `macfk <cmd> --jsonl` → one JSON object per line on stdout.
- `macfk <cmd> --format csv|plain|markdown|html` → chosen format on stdout.
- `macfk <cmd> --output <file>` → write to file instead of stdout.

### 2.5 Files to create/modify

- `macfk/__init__.py` — restore package (was deleted from working tree).
- `macfk/__main__.py` — `python -m macfk` entry.
- `macfk/design.py` — restore palette constants (shared with TUI).
- `macfk/output.py` — restore output renderer (shared with TUI where useful).
- `macfk/cli.py` — **rewrite** with the new command hierarchy (Typer).
- `tests/unit/test_cli_redesign.py` — CLI command tests with `CliRunner`.

---

## 3. Phase 2 — TUI redesign

### 3.1 Information architecture — six primary areas

```
┌─────────────────────────────────────────────────────────────┐
│ MACSOC  ● LOCAL  ● macOS ARM64  ● READ ONLY                 │
│ OPEN FINDINGS: 12   ACTIVE MONITORS: 03                     │
├──────────┬───────────────────────────────────────────────────┤
│ WORKSPACE│ MAIN CONTENT REGION (context-dependent)           │
│ › Overview│                                                  │
│  Investigations│                                              │
│  Findings       [CONTEXTUAL DETAIL PANEL]                   │
│  Timeline       (entity relationships, evidence, actions)   │
│  Evidence                                                  │
│  Tools                                                       │
│                                                              │
│ OPERATIONS                                                     │
│  Process   Network   Persistence   Malware                  │
├──────────┴───────────────────────────────────────────────────┤
│ [ / ] Search   [ : ] Commands   [ ? ] Help   [ Q ] Quit      │
└─────────────────────────────────────────────────────────────┘
```

**Persistent application shell:**
1. Application header — app name, locality indicator (LOCAL / macOS / ARM64 /
   READ ONLY), open findings count, active monitors count.
2. Workspace navigation (left rail) — the six primary areas + secondary
   settings accessible from command palette.
3. Main content region — renders the active area's content.
4. Contextual detail panel (right side, where appropriate) — entity
   relationships, evidence, actions for the selected item.
5. Status/footer area — keyboard shortcut hints, busy state, collection scope.

**Do not create a separate disconnected screen for every tiny feature.** Use
the persistent shell with content swapping and optional detail panels.

### 3.2 The six areas

#### 01. Overview — Host posture
Answers "What's happening on this Mac?"
- System security assessment summary
- Current alerts by severity
- Module health (healthy / unhealthy / needs permissions)
- Recent activity (latest runs)
- Quick investigation actions (scan host, hunt persistence, inspect process)

#### 02. Investigations — Investigation workspace (THE HEART)
- Active investigation context (selected entity + related entities)
- Entity selection: process, file, network endpoint, user, persistence item
- Tabs within an investigation: Overview / Tree / Files / Network /
  Persistence / Logs
- Relationships panel (parent process, child processes, open files,
  network connections, related LaunchAgents, related findings)
- Evidence panel (SHA-256, code-signature, arguments, timestamps)
- Actions panel (inspect executable, inspect parent, find related persistence,
  add to investigation)

#### 03. Findings — Analyst alert queue
- List of findings with severity, confidence, evidence, relationships,
  investigation status
- Filters: severity, status, module, source, search
- Selecting a finding opens its detail (evidence-backed, related entities)

#### 04. Timeline — Correlated events
- Chronological events across processes, files, users, network connections,
  persistence, logs
- Filters: source, process, user, time range, search

#### 05. Evidence — Evidence browser
- Collected artifacts with hashes, source metadata, collection history,
  integrity status
- Verify hash, export, link to findings

#### 06. Tools — Searchable tool catalog
- Grouped into: Processes, Network, Malware, Persistence, Privacy, Forensics,
  System Security
- Tool detail: description, permissions required, outputs, last execution
- Launch via shared execution engine (not module IDs exposed as primary UI)

### 3.3 Settings

Accessible from the command palette (`:`) or a secondary navigation area, NOT
a top-level numbered screen. Covers data retention, threat-intel opt-in,
permission explanations.

---

## 4. Phase 3 — Investigation workspace (the most important feature)

### 4.1 Investigation context model

A reusable investigation context that can contain:

| Field | Description |
|-------|-------------|
| `selected_entity` | The entity under investigation (process, file, connection, application, extension, user, persistence item) |
| `entity_type` | One of: process, file, connection, application, extension, user, persistence |
| `related_files` | Files related to the selected entity |
| `related_network_connections` | Network connections related to the entity |
| `related_persistence_items` | Launch agents, login items, cron jobs related to the entity |
| `related_users` | Users associated with the entity |
| `related_events` | Timeline events related to the entity |
| `related_findings` | Findings related to the entity |
| `evidence_references` | Evidence IDs referenced in this investigation |

### 4.2 Navigation without losing context

- The analyst can click/navigate from a finding → related process → related
  persistence item → related network connection, and the investigation
  context follows them.
- A breadcrumb or context strip shows the current investigation path.
- "Add to investigation" on any entity adds it to the current context.
- "Clear investigation" resets the context.

### 4.3 Investigation tabs (within an investigation)

| Tab | Purpose |
|-----|---------|
| Overview | Entity summary, severity, confidence, quick actions |
| Tree | Process tree / file hierarchy / relationship graph |
| Files | Open files, loaded libraries, dropped files |
| Network | Connections, listeners, DNS resolutions |
| Persistence | Launch agents, login items, startup items |
| Logs | Related log entries from system & application logs |

### 4.4 Files to create/modify

- `apps/workbench/state/investigation.py` — `InvestigationContext` dataclass
  + context manager on `AppState`.
- `apps/workbench/screens/investigations.py` — Investigation workspace screen.
- `apps/workbench/widgets/investigation/` — entity detail panel, relationship
  tree, evidence panel, actions panel.
- Update `apps/workbench/app.py` — six-area shell, persistent navigation.
- Update `apps/workbench/state/app_state.py` — add investigation context,
  remove per-screen selection fields where superseded.

---

## 5. Phase 4 — Command palette

### 5.1 Global command palette (`:`)

A global, searchable command palette available from any view.

**Must support:**
- Fuzzy search over commands and entities.
- Navigation: `:overview`, `:investigations`, `:findings`, `:timeline`,
  `:evidence`, `:tools`.
- Tool discovery: `:tools process`, `:tools network`, etc.
- Module execution: `:run proc_hunter` (maps to underlying module, permissions
  checked).
- Investigation commands: `:inspect process 1234`, `:hunt persistence`.
- Finding filters: `:findings severity:high`, `:findings status:new`.
- Case commands: `:open CASE-001`, `:create case`.
- Context-sensitive suggestions (depends on current view + selection).

**Security:** The palette must NOT bypass module permissions or execution
controls. Every execution goes through `can_launch` + the shared execution
engine.

### 5.2 Files to create/modify

- `apps/workbench/widgets/command_palette.py` — fuzzy-searchable command
  palette widget.
- `apps/workbench/commands.py` — command registry + handlers.
- Keybinding: `:` opens the palette.

---

## 6. Phase 5 — Keyboard interaction

### 6.1 Keybinding system

| Key | Action | Scope |
|-----|--------|-------|
| `j` / `k` | Move down / up | Lists, tables, palettes |
| `h` / `l` | Move between panels | Main shell (left rail ↔ content ↔ detail) |
| `Enter` | Open selected item / detail | All lists |
| `Esc` | Go back / close overlay | Detail screens, overlays, palettes |
| `/` | Search current view | All list/searchable views |
| `:` | Open command palette | Global |
| `?` | Contextual help | Global |
| `Tab` | Next focusable element | Global |
| `g` + `o`/`i`/`f`/`t`/`e` | Go to workspace section | Global (Overview/Investigations/Findings/Timeline/Evidence/Tools) |
| `q` | Back or quit (context-dependent) | Global |

### 6.2 Footer hints

Show the available keys contextually in the footer. Avoid conflicting
shortcuts. Document all global and contextual bindings in
`apps/workbench/keybindings.py` (single source of truth).

### 6.3 Files to create/modify

- `apps/workbench/keybindings.py` — rewrite for the new keybinding system.
- `apps/workbench/app.py` — wire new bindings into `MacSOCApp.BINDINGS`.

---

## 7. Phase 6 — Visual quality

### 7.1 Palette (retained)

- Structural pink: `GUMMY_PINK = #ff2e88` (borders, dividers)
- Amber focus: `AMBER = #ffb454` (focus border, mode indicator)
- No blue anywhere
- Background: `DEEP_PANEL_BG = #0f0d0a`, panel: `DARK_PANEL_BG = #1c1810`
- Text: `TEXT_PRIMARY = #fff4dd`, `TEXT_MUTED = #cdbb95`
- Success: `PHOSPHOR = #b6ff5c`, errors: `GUMMY_RED = #ff5c7a`

### 7.2 Visual requirements

| Requirement | Specification |
|-------------|---------------|
| Consistent spacing | Defined padding/margin scale used everywhere. |
| Strong visual hierarchy | Headings, section titles, body text, hints clearly differentiated. |
| Readable terminal typography | Monospace, adequate contrast, no tiny text. |
| Consistent table layouts | Zebra stripes, clear column headers, ellipsis overflow. |
| Clear empty states | Explain what to do next (not blank). |
| Loading & progress indicators | Spinner + message during execution. |
| Error states | Clear message + suggested next step. |
| Permission warnings | Visible when a module can't launch due to missing permissions. |
| Responsive layouts | Usable at small terminal sizes (reflow, hide non-critical panels). |
| Focus indicators | Amber border on focused element, always visible. |
| Context-sensitive help | `?` shows help relevant to current view. |

**Anti-patterns to avoid:**
- Excessive borders or decorative elements.
- Clutter.
- Turning every data item into a card.
- Static sample data in production UI.

---

## 8. Phase 7 — Testing

All tests use synthetic fixtures. Nothing depends on the developer's live macOS
system.

| Test area | What to test | File |
|-----------|-------------|------|
| CLI commands | Every command: exit codes, output formats, help, errors | `tests/unit/test_cli_redesign.py` |
| CLI output | JSON, JSONL, CSV, plain on stdout; progress on stderr | `tests/unit/test_cli_output.py` |
| TUI navigation | Six areas switch via keyboard, no mouse | `apps/workbench/tests/test_navigation.py` |
| Keyboard interactions | j/k/h/l, Enter, Esc, /, :, ?, Tab, g sequences | `apps/workbench/tests/test_keybindings.py` |
| Responsive terminal | Usable at small sizes (80×24, 40×20) | `apps/workbench/tests/test_responsive.py` |
| Command palette | Fuzzy search, navigation, tool discovery, execution | `apps/workbench/tests/test_command_palette.py` |
| Search | Filters actual data across findings/timeline/tools | `apps/workbench/tests/test_search.py` |
| Investigation context | Entity selection, related entities, context persistence | `apps/workbench/tests/test_investigation.py` |
| Module execution | Uses shared execution engine, progress, cancellation | `apps/workbench/tests/test_execution_integration.py` |
| Empty & error states | Empty lists explain next steps, errors show diagnostics | `apps/workbench/tests/test_empty_states.py` |
| Backwards compat | Old command aliases still work with deprecation hints | `tests/unit/test_cli_backwards_compat.py` |

### 8.1 Test fixtures

Extend `apps/workbench/tests/fakes.py` with:
- `FakeInvestigationContext` — deterministic investigation state.
- Additional module views grouped by category (processes, network, malware, ...).
- Findings with evidence references and related entities.
- Timeline entries with process/user/source correlations.

---

## 9. Phase 8 — Implementation roadmap (order of work)

```
Phase A: Foundation
  A1. Restore macfk package (__init__.py, __main__.py, design.py, output.py)
  A2. Add InvestigationContext to AppState
  A3. Extend FakeCoreAPI + fixtures for investigation/search testing

Phase B: CLI redesign
  B1. Write macfk/cli.py with new command hierarchy
  B2. Add backwards-compat aliases + deprecation hints
  B3. Add shell completion
  B4. CLI tests

Phase C: TUI shell + six areas
  C1. Rewrite app.py: persistent shell, header, workspace nav, footer
  C2. Overview, Investigations, Findings, Timeline, Evidence, Tools screens
  C3. Command palette widget + command registry
  C4. New keybinding system + footer hints
  C5. TUI navigation + keyboard tests

Phase D: Investigation workspace
  D1. Investigation context screens + entity detail panels
  D2. Relationships, evidence, actions panels
  D3. Investigation tabs (Overview/Tree/Files/Network/Persistence/Logs)
  D4. Investigation-context tests

Phase E: Polish & testing
  E1. Visual quality review (spacing, hierarchy, empty states, errors)
  E2. Responsive terminal tests
  E3. Full test suite (all existing + new)
  E4. Documentation updates (README, keybindings)
```

---

## 10. Acceptance criteria

The redesign is complete when:

- [ ] An analyst can discover and execute any tool without knowing internal
  module IDs (CLI `tools list` + TUI Tools area grouped by category).
- [ ] The CLI provides a coherent command hierarchy (`scan`, `hunt`, `inspect`,
  `monitor`, `collect`, `findings`, `cases`, `report`, `tools`, `config`).
- [ ] The TUI has consistent navigation via a persistent shell (not numbered
  screens `1`–`7`).
- [ ] An analyst can investigate related entities without repeatedly switching
  disconnected screens (investigation context persists across entity
  navigation).
- [ ] Findings are evidence-backed (finding detail exposes evidence
  references + related entities).
- [ ] The command palette supports the main workflow (fuzzy search,
  navigation, tool discovery, execution, finding filters).
- [ ] Every interactive element is functional (search filters real data,
  selection updates detail panels, execution uses shared engine).
- [ ] The application remains usable in smaller terminal sizes.
- [ ] Existing module execution and shared contracts continue to work
  (module engine, detection engine, database, collectors untouched).
- [ ] All existing and new tests pass.
- [ ] No new security modules added during this task.

---

## 11. Files summary

### New files
```
docs/ux-redesign-plan.md              (this file)
macfk/__init__.py
macfk/__main__.py
macfk/design.py
macfk/output.py
macfk/cli.py
apps/workbench/state/investigation.py
apps/workbench/screens/investigations.py
apps/workbench/widgets/investigation/__init__.py
apps/workbench/widgets/investigation/entity_panel.py
apps/workbench/widgets/investigation/relationships.py
apps/workbench/widgets/investigation/evidence_panel.py
apps/workbench/widgets/investigation/actions_panel.py
apps/workbench/widgets/command_palette.py
apps/workbench/commands.py
tests/unit/test_cli_redesign.py
tests/unit/test_cli_output.py
tests/unit/test_cli_backwards_compat.py
apps/workbench/tests/test_navigation.py
apps/workbench/tests/test_keybindings.py
apps/workbench/tests/test_responsive.py
apps/workbench/tests/test_command_palette.py
apps/workbench/tests/test_search.py
apps/workbench/tests/test_investigation.py
apps/workbench/tests/test_execution_integration.py
apps/workbench/tests/test_empty_states.py
```

### Modified files
```
apps/workbench/app.py          — persistent shell, six areas, new bindings
apps/workbench/state/app_state.py — add InvestigationContext, remove per-screen selection
apps/workbench/keybindings.py  — new keybinding system
apps/workbench/screens/*.py    — reworked for six-area shell (or replaced)
tests/unit/test_macos_cli.py   — updated for new CLI (or new test files above)
```

### Untouched (do not modify)
```
core/module_manager/
core/execution/
core/findings/
core/evidence/
core/reporting/
core/storage/
core/contracts/
modules/*                      (all 16 module collectors)
```
