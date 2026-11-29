# MacSOC TUI Redesign — Specification

**Source of truth:** `docs/ux-redesign-plan.md` (objectives, constraints,
acceptance criteria). This document specifies the TUI navigation,
information architecture, components, keybindings, and visual quality.

**Implementation target:** `apps/workbench/` (Textual app).

---

## 1. Information architecture — six primary areas

The TUI uses a **persistent application shell** rather than disconnected
numbered screens. The shell contains:

```
┌──────────────────────────────────────────────────────────────────────┐
│ MACSOC  ● LOCAL  ● macOS ARM64  ● READ ONLY                          │
│ OPEN FINDINGS: 12   ACTIVE MONITORS: 03                              │
├──────────┬────────────────────────────────────────────────────────────┤
│ WORKSPACE│ MAIN CONTENT REGION                                         │
│ › Overview│                                                            │
│  Investigations│          [CONTEXTUAL DETAIL PANEL]                   │
│  Findings       │   Entity relationships                               │
│  Timeline       │   Evidence                                           │
│  Evidence       │   Actions                                            │
│  Tools          │                                                      │
│                 │                                                      │
│ OPERATIONS                                                  │          │
│  Process  Net  Persist  Malware                                     │
├──────────┴────────────────────────────────────────────────────────────┤
│ [ / ] Search   [ : ] Commands   [ ? ] Help   [ Q ] Quit               │
└──────────────────────────────────────────────────────────────────────┘
```

### Shell regions

| Region | Purpose |
|--------|---------|
| Application header | App name, locality (LOCAL / macOS / ARM64 / READ ONLY), open findings count, active monitors count |
| Workspace navigation (left rail) | Six primary areas; settings reachable via command palette |
| Main content region | Renders the active area's content |
| Contextual detail panel (right) | Entity relationships, evidence, actions for selected item |
| Status/footer | Keyboard shortcut hints, busy state, collection scope |

**Do not create a separate disconnected screen for every tiny feature.** Use
content swapping within the persistent shell plus optional detail panels.

---

## 2. The six areas

### 01. Overview — Host posture
Answers "What's happening on this Mac?"

- System security assessment summary
- Current alerts by severity (counts + list)
- Module health: healthy / unhealthy / needs permissions
- Recent activity (latest runs)
- Quick investigation actions: scan host, hunt persistence, inspect process

### 02. Investigations — Investigation workspace (THE HEART)

A reusable investigation context that persists as the analyst navigates
between related entities.

**Investigation context contains:**
- Selected entity (process, file, connection, application, extension, user,
  persistence item)
- Entity type
- Related files, network connections, persistence items, users, events,
  findings
- Evidence references

**Tabs within an investigation:**
| Tab | Purpose |
|-----|---------|
| Overview | Entity summary, severity, confidence, quick actions |
| Tree | Process tree / file hierarchy / relationships |
| Files | Open files, loaded libraries |
| Network | Connections, listeners |
| Persistence | Launch agents, login items |
| Logs | Related log entries |

**Relationships panel:** parent process, child processes, open files, network
connections, related LaunchAgents, related findings.

**Evidence panel:** executable SHA-256, code-signature assessment, process
arguments, collection timestamps.

**Actions panel:** inspect executable, inspect parent, inspect network
connections, find related persistence, add to investigation.

### 03. Findings — Analyst alert queue

- List of findings with severity, confidence, evidence, relationships,
  investigation status
- Filters: severity, status, module, source, search
- Selecting a finding opens its detail (evidence-backed)

### 04. Timeline — Correlated events

- Chronological events across processes, files, users, network connections,
  persistence, logs
- Filters: source, process, user, time range, search

### 05. Evidence — Evidence browser

- Collected artifacts with hashes, source metadata, collection history,
  integrity status
- Verify hash, export, link to findings

### 06. Tools — Searchable tool catalog

Grouped into: Processes, Network, Malware, Persistence, Privacy, Forensics,
System Security.

- Tool detail: description, permissions required, outputs, last execution
- Launch via shared execution engine (internal module IDs not exposed as
  primary UI)

---

## 3. Settings

Accessible from the command palette (`:`) or a secondary navigation area —
NOT a top-level numbered screen.

Covers: data retention, threat-intel opt-in (opt-in only), permission
explanations (level 0–3).

---

## 4. Command palette (`:`)

Global, searchable command palette available from any view.

**Supports:**
- Fuzzy search over commands and entities.
- Navigation: `:overview`, `:investigations`, `:findings`, `:timeline`,
  `:evidence`, `:tools`.
- Tool discovery: `:tools process`, `:tools network`, etc.
- Module execution: `:run proc_hunter` (permissions checked via `can_launch`).
- Investigation commands: `:inspect process 1234`, `:hunt persistence`.
- Finding filters: `:findings severity:high`, `:findings status:new`.
- Case commands: `:open CASE-001`, `:create case`.
- Context-sensitive suggestions based on current view + selection.

**Security:** The palette does NOT bypass module permissions or execution
controls. Every execution goes through `can_launch` + the shared execution
engine.

---

## 5. Keyboard interaction

### 5.1 Global keybindings

| Key | Action | Scope |
|-----|--------|-------|
| `j` / `k` | Move down / up | Lists, tables, palettes |
| `h` / `l` | Move between panels | Shell: left rail ↔ content ↔ detail |
| `Enter` | Open selected item / detail | All lists |
| `Esc` | Go back / close overlay | Detail screens, overlays, palettes |
| `/` | Search current view | All list/searchable views |
| `:` | Open command palette | Global |
| `?` | Contextual help | Global |
| `Tab` | Next focusable element | Global |
| `g` `o` | Go to Overview | Global |
| `g` `i` | Go to Investigations | Global |
| `g` `f` | Go to Findings | Global |
| `g` `t` | Go to Timeline | Global |
| `g` `e` | Go to Evidence | Global |
| `g` `T` | Go to Tools | Global |
| `q` | Back or quit (context-dependent) | Global |

### 5.2 Footer hints

Show available keys contextually in the footer. Avoid conflicting shortcuts.
Document all global and contextual bindings in `apps/workbench/keybindings.py`
(single source of truth, mirrored in `app.BINDINGS`).

---

## 6. Visual quality

### 6.1 Palette (retained — structural pink, amber focus, no blue)

| Role | Constant | Hex |
|------|----------|-----|
| Deep background | `DEEP_PANEL_BG` | `#0f0d0a` |
| Panel background | `DARK_PANEL_BG` | `#1c1810` |
| Selected background | `SELECTED_BG` | `#3a2a0f` |
| Hover background | `HOVER_BG` | `#4a3512` |
| Structural pink (borders) | `GUMMY_PINK` | `#ff2e88` |
| Light pink (hints) | `GUMMY_LIGHT_PINK` | `#ff9ec9` |
| Error red | `GUMMY_RED` | `#ff5c7a` |
| Amber focus | `AMBER` | `#ffb454` |
| Yellow selected text | `YELLOW` | `#ffe08a` |
| Phosphor success | `PHOSPHOR` | `#b6ff5c` |
| Text primary | `TEXT_PRIMARY` | `#fff4dd` |
| Text muted | `TEXT_MUTED` | `#cdbb95` |

**No blue anywhere.**

### 6.2 Visual requirements

| Requirement | Specification |
|-------------|---------------|
| Consistent spacing | Defined padding/margin scale used everywhere. |
| Strong visual hierarchy | Headings > section titles > body > hints, clearly differentiated. |
| Readable terminal typography | Monospace, adequate contrast, no tiny text. |
| Consistent table layouts | Zebra stripes, clear headers, ellipsis overflow. |
| Clear empty states | Explain what to do next (never blank). |
| Loading & progress | Spinner + message during execution. |
| Error states | Clear message + suggested next step. |
| Permission warnings | Visible when a module can't launch due to missing permissions. |
| Responsive layouts | Usable at small terminal sizes (reflow, hide non-critical panels). |
| Focus indicators | Amber border on focused element, always visible. |
| Context-sensitive help | `?` shows help relevant to current view. |

### 6.3 Anti-patterns (do not)

- Excessive borders or decorative elements.
- Clutter.
- Turning every data item into a card.
- Static sample data in production UI.
- Colour as the only signal (always icon + label).

---

## 7. Components

### 7.1 Application shell (`apps/workbench/app.py`)
`MacSOCApp` — owns the widget tree, global keybindings, shell layout, and
navigation between the six areas. Persistent header + left rail + main +
detail panel + footer.

### 7.2 Area screens (`apps/workbench/screens/`)
- `overview.py` — host posture.
- `investigations.py` — investigation workspace.
- `findings.py` — findings alert queue.
- `timeline.py` — correlated events.
- `evidence.py` — evidence browser.
- `tools.py` — tool catalog.

### 7.3 Investigation widgets (`apps/workbench/widgets/investigation/`)
- `entity_panel.py` — selected entity summary.
- `relationships.py` — relationship tree (parent, children, files, network,
  persistence, findings).
- `evidence_panel.py` — evidence for the selected entity.
- `actions_panel.py` — actions available for the selected entity.

### 7.4 Command palette (`apps/workbench/widgets/command_palette.py`)
Fuzzy-searchable command palette widget.

### 7.5 Common widgets (`apps/workbench/widgets/common.py`)
- `HeaderBar`, `FooterBar`, `EmptyState`, `KeyHint`.

### 7.6 State (`apps/workbench/state/`)
- `app_state.py` — `AppState` + `InvestigationContext`.
- `investigation.py` — `InvestigationContext` dataclass.

---

## 8. Data flow

```
User selects entity (e.g. process from Findings)
      │
      ▼
AppState.investigation_context.set(entity, type, related...)
      │
      ▼
Investigations screen renders entity + tabs
      │
      ├─► Relationships panel (from context.related_*)
      ├─► Evidence panel (from context.evidence_references)
      └─► Actions panel (context-appropriate actions)
      │
      ▼
User navigates to related entity (e.g. "related persistence")
      │
      ▼
Investigation context updates (new selected entity), context preserved
      │
      ▼
Screen re-renders with new entity, breadcrumb shows path
```

---

## 9. Files

### New
```
apps/workbench/state/investigation.py          — InvestigationContext
apps/workbench/screens/investigations.py       — Investigation workspace
apps/workbench/widgets/investigation/__init__.py
apps/workbench/widgets/investigation/entity_panel.py
apps/workbench/widgets/investigation/relationships.py
apps/workbench/widgets/investigation/evidence_panel.py
apps/workbench/widgets/investigation/actions_panel.py
apps/workbench/widgets/command_palette.py      — fuzzy-search palette
apps/workbench/commands.py                     — command registry + handlers
```

### Modified
```
apps/workbench/app.py          — persistent shell, six areas, new bindings
apps/workbench/state/app_state.py — add InvestigationContext
apps/workbench/keybindings.py  — new keybinding system
apps/workbench/screens/{overview,findings,timeline,evidence,tools}.py — reworked for shell
apps/workbench/screens/reports.py — moved to command palette / secondary nav
apps/workbench/screens/settings.py — moved to command palette / secondary nav
```

### Untouched
```
core/*, modules/*, schemas/*, rules/*
```

---

## 10. Acceptance criteria (TUI-specific)

- [ ] Six primary areas accessible via persistent shell (not numbered 1–7).
- [ ] Investigation context persists across entity navigation.
- [ ] Command palette opens with `:`, supports fuzzy search + execution.
- [ ] Keyboard navigation: j/k/h/l, Enter, Esc, /, :, ?, Tab, g sequences.
- [ ] Footer shows contextual key hints.
- [ ] Every interactive element works (search filters real data, selection
  updates detail panels).
- [ ] Empty states explain what to do next.
- [ ] Loading/progress indicators during execution.
- [ ] Error states show diagnostics.
- [ ] Permission warnings when modules can't launch.
- [ ] Usable at small terminal sizes (80×24, 40×20).
- [ ] Palette: structural pink, amber focus, no blue.
- [ ] All TUI tests pass.
