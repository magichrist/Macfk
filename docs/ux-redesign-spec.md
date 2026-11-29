# MacSOC UX Redesign Specification

**Status:** Proposed  
**Scope:** CLI + TUI interaction model only.  
**Explicitly out of scope:** New security modules, module engine changes, detection engine changes, database schema changes, module collector rewrites.

---

## 1. Context & Problem Statement

MacSOC currently functions as a **module launcher with a collection of disconnected screens** rather than a professional SOC analyst workbench.

The CLI (`macfk modules`, `macfk run proc_hunter`, `macfk findings`, ...) and the TUI (seven numbered screens) expose the software's **internal architecture** — Python module IDs, internal screen names, and collector boundaries — instead of the **analyst's investigative workflow**.

An analyst investigating a suspicious application must navigate between six unrelated module screens, mentally correlating results. The TUI opens on an Overview dashboard that hides the module catalog behind a numeric key (`2`). Navigation is numeric (`1-7`) rather than editor-like (`j/k`, `h/l`, `:`, `/`, `?`).

This is a **redesign of the interaction model**, not a cosmetic refinement. The module engine, detection engine, database, and collectors are preserved.

---

## 2. Goals

| # | Goal |
|---|------|
| G1 | An analyst can discover and execute any tool without knowing internal module IDs (`proc_hunter`, `net_hunter`, ...). |
| G2 | The CLI provides a coherent, activity-oriented command hierarchy (`scan`, `hunt`, `inspect`, `monitor`, `collect`, `findings`, `cases`, `report`, `tools`, `config`). |
| G3 | The TUI has a single persistent application shell with consistent navigation, not seven disconnected numbered screens. |
| G4 | An investigator can inspect a single entity (process, file, connection, user, persistence item) and traverse its relationships without losing investigation context. |
| G5 | All findings are evidence-backed; evidence references, hashes, and integrity status are visible in the UI. |
| G6 | A global command palette (`:`) supports fuzzy search, navigation, tool execution, and investigation commands. |
| G7 | Every interactive element is functional; empty states explain what to do next; loading/progress reflects real execution. |
| G8 | The application remains usable in small terminal sizes; keyboard-first with clear focus indicators. |

---

## 3. Non-Goals

- Do not add new security modules during this task.
- Do not rewrite the module engine, execution engine, detection engine, database, or module collectors unless a documented UX integration issue requires it.
- Do not change the frozen JSON schemas or shared data contracts (`Observation`, `Finding`, `Evidence`, `ModuleResult`).
- Do not add cloud, multi-tenancy, remote surveillance, automatic remediation, or any of the README's explicit non-goals.

---

## 4. CLI Redesign

### 4.1 Command structure

```
macfk
│
├── scan
│   ├── host
│   ├── processes
│   ├── network
│   ├── persistence
│   └── security
│
├── hunt
│   ├── malware
│   ├── persistence
│   ├── network
│   ├── processes
│   └── suspicious-files
│
├── inspect
│   ├── process <pid|name>
│   ├── file <path>
│   ├── connection <endpoint>
│   ├── application <name>
│   ├── extension <id>
│   └── user <name>
│
├── monitor
│   ├── processes
│   ├── network
│   └── filesystem
│
├── collect
│   ├── triage [--case CASE-ID]
│   ├── logs [--since DURATION]
│   └── forensic [--case CASE-ID]
│
├── findings
│   ├── list [--severity X] [--module X] [--status X]
│   ├── show <finding-id>
│   └── search <query>
│
├── cases
│   ├── create [--title TITLE]
│   ├── list
│   ├── open <case-id>
│   └── export <case-id> [--format html|json|markdown]
│
├── report
│   ├── host [--format html|json|markdown|jsonl]
│   ├── security [--format html|json|markdown|jsonl]
│   ├── incident <case-id> [--format html|json|markdown|jsonl]
│   └── forensic <case-id> [--format html|json|markdown|jsonl]
│
├── tools
│   ├── list [--group X]
│   └── info <tool-id>
│
├── config
│   └── show
│
└── doctor
```

### 4.2 Example usage

```
# General host security assessment
macfk scan host

# Investigate persistence across all users
macfk hunt persistence --all-users

# Inspect a specific process
macfk inspect process 1234

# Hunt suspicious network connections in the last 24h
macfk hunt network --since 24h

# Collect triage artifacts for an incident case
macfk collect triage --case CASE-001

# List high-severity findings
macfk findings list --severity high

# Generate an incident report
macfk report incident CASE-001 --format html
```

### 4.3 CLI requirements

- Excellent `--help` output with examples for every command and subcommand.
- Consistent argument naming (`--since`, `--severity`, `--module`, `--case`, `--format`, `--all-users`).
- Shell completion (bash/zsh/fish).
- Output: JSON, JSONL, and human-readable (default human-readable; `--format json|jsonl|human`).
- Progress displayed on stderr; structured results on stdout.
- Meaningful exit codes (0 = success, 1 = error, 2 = usage, 130 = interrupted).
- Explicit collection scope per command.
- No unexpected privilege elevation; missing permissions reported as a clear error, not silently skipped.
- No destructive commands (read-only by default).
- Backwards compatibility where practical; new command vocabulary designed first.

---

## 5. TUI Redesign

### 5.1 Visual structure (persistent application shell)

```
MACSOC
LOCAL  ·  macOS · ARM64 · READ ONLY

OPEN FINDINGS   #12        ACTIVE MONITORS   #03

┌─────────────────────┬──────────────────────────────────────────┐
│ WORKSPACE           │  MAIN CONTENT                            │
│ › Overview          │                                          │
│   Investigations    │                                          │
│   Findings          │                                          │
│   Timeline          │                                          │
│   Evidence          │                                          │
│                     │                                          │
│ OPERATIONS          │                                          │
│   Process           │                                          │
│   Network           │                                          │
│   Persistence       │                                          │
│   Malware           │                                          │
│                     │                                          │
│ [ / ] Search        │  [detail panel / investigation context]  │
│ [ : ] Commands      │                                          │
│ [ ? ] Help   [ Q ]  │                                          │
│   Quit              │                                          │
└─────────────────────┴──────────────────────────────────────────┘
```

The shell has:
- **Application header** — app name, local/read-only indicator, host platform, open findings count, active monitors count.
- **Workspace navigation** (left rail) — Overview, Investigations, Findings, Timeline, Evidence.
- **Operations rail** (secondary) — Process, Network, Persistence, Malware quick actions.
- **Main content region** — the active view.
- **Contextual detail panel** — where appropriate (investigation workspace, finding detail, evidence detail).
- **Status/footer area** — keyboard hints, status line.
- **Command palette overlay** — global `:`.

### 5.2 Six primary areas

| Area | Purpose |
|------|---------|
| **01. Overview** | Host posture, current alerts, module health, recent activity, quick investigation actions. Answers: "What's happening on this Mac?" |
| **02. Investigations** | Interactive investigation workspace. Select a process, file, network endpoint, user, or persistence item; inspect related evidence. |
| **03. Findings** | Analyst-oriented alert queue with severity, confidence, evidence, relationships, and investigation status. |
| **04. Timeline** | Correlated events across processes, files, users, network connections, persistence, and logs. |
| **05. Evidence** | Evidence browser, hashes, source metadata, collection history, integrity status, exports. |
| **06. Tools** | Searchable tool catalog grouped by Processes, Network, Malware, Persistence, Privacy, Forensics, System Security. |

Settings is accessible from the command palette or a secondary navigation area — not a top-level numbered screen.

### 5.3 Navigation model (keyboard-first)

Not numeric `1-7`. Familiar terminal-editor navigation:

| Key | Action |
|-----|--------|
| `j` / `k` | Move down/up |
| `h` / `l` | Move between panels |
| `Enter` | Open selected item |
| `Esc` | Go back |
| `/` | Search current view |
| `:` | Open command palette |
| `?` | Contextual help |
| `Tab` | Next focusable element |
| `g` sequences | Go to workspace sections |
| `q` | Back or quit depending on context |

Show available keys in the footer. Avoid conflicting shortcuts; document all global and contextual bindings.

### 5.4 Command palette (`:`)

Global, fuzzy-searchable palette supporting:
- Navigation (jump to any area).
- Tool discovery and execution.
- Investigation commands (`:scan host`, `:hunt persistence`, `:inspect process 1234`, `:collect triage`, `:findings severity:high`, `:open CASE-001`).
- Finding filters.
- Context-sensitive suggestions.
- Must not bypass module permissions or execution controls.

### 5.5 Investigation workspace (the heart of MacSOC)

A reusable investigation context containing:
- Selected process / executable / file / connection / user / persistence item.
- Related files, network connections, persistence items, users, events, findings.
- Evidence references.

Example — process investigation:

```
PROCESS INVESTIGATION
─────────────────────────────────────────────────────────
Process: update-service
PID: 1234
User: root
Path: /Users/shared/update-service
Signature: Unsigned

 [OVERVIEW] [TREE] [FILES] [NETWORK] [PERSISTENCE] [LOGS]

Relationships
 ├── Parent process
 ├── Child processes
 ├── Open files
 ├── Network connections
 ├── Related LaunchAgents
 └── Related findings

Evidence
 ├── Executable SHA256
 ├── Code-signature assessment
 ├── Process arguments
 └── Collection timestamps

Actions
 ├── Inspect executable
 ├── Inspect parent
 ├── Inspect network connections
 ├── Find related persistence
 └── Add to investigation
```

The analyst navigates between related entities without losing investigation context.

### 5.6 Visual quality

- Consistent spacing; strong visual hierarchy; readable terminal typography.
- Consistent table layouts; clear empty states; loading/progress indicators; error states; permission warnings.
- Responsive layouts for terminal resizing; focus indicators; context-sensitive help.
- Retain the project palette: structural pink (`#ff2e88`), amber focus (`#ffb454`), **no blue**.
- No excessive borders or decorative elements; avoid clutter; avoid turning every data item into a card.

---

## 6. Functional Requirements

Every visible interactive element must work:
- Search filters actual data (not static samples).
- Selection updates detail panels.
- Findings expose their evidence.
- Tool execution uses the shared execution engine.
- Progress reflects actual execution.
- Cancellation is supported when safe.
- Failed execution preserves diagnostics.
- Empty states explain what to do next.
- No static sample data in production UI; synthetic fixtures only for tests.

---

## 7. Testing Requirements

- CLI command tests (every command + subcommand).
- TUI navigation tests (workspace switching, panel navigation).
- Keyboard interaction tests (`j/k/h/l/Enter/Esc//`/`:/?/Tab`).
- Responsive terminal-size tests.
- Command palette tests (fuzzy search, suggestions, execution).
- Search tests (filtering actual data).
- Investigation-context tests (entity traversal, context preservation).
- Module execution integration tests.
- Empty and error state tests.
- Use synthetic fixtures only.

---

## 8. Acceptance Criteria

The redesign is complete when:

1. An analyst can discover and execute any tool without knowing internal module IDs.
2. The CLI provides a coherent command hierarchy (`scan`, `hunt`, `inspect`, `monitor`, `collect`, `findings`, `cases`, `report`, `tools`, `config`, `doctor`).
3. The TUI has consistent navigation via a persistent shell (no seven disconnected numbered screens).
4. An analyst can investigate related entities without repeatedly switching disconnected screens.
5. Findings are evidence-backed with visible evidence references.
6. The command palette supports the main workflow (navigation, tool execution, investigation commands).
7. Every interactive element is functional; no static sample data in production UI.
8. The application remains usable in smaller terminal sizes.
9. Existing module execution and shared contracts continue to work.
10. All existing and new tests pass.
