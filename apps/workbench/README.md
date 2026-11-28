# MacSOC Workbench UI

Keyboard-driven Textual TUI that presents and coordinates MacSOC security
investigation modules. The workbench presents and coordinates tools; it does **not**
implement any security collection logic of its own. All collection is delegated to
the shared core APIs owned by agent-01 (module manager, findings, evidence,
reporting, execution, permissions) through the `CoreAPI` protocol.

## Scope (agent-02)

Exclusive ownership: `apps/workbench/**`, `docs/plans/agents/agent-02-workbench-ui.md`,
`docs/plans/progress/agent-02.json`. Read-only: `core/**`, `modules/**`, top-level
`tests/**`.

## Architecture

- `apps/workbench/app.py` — `MacSOCApp`: global keybindings, screen navigation,
  lifecycle. Holds an `AppState` wrapping a `CoreAPI`.
- `apps/workbench/state/app_state.py` — `AppState`: mutable UI state (current view,
  filters, selection, run progress) plus derived helpers. Screens read state via
  `self.app.state`.
- `apps/workbench/api/protocol.py` — `CoreAPI` protocol (the interface the UI
  requires from core) and `MacSOCCoreAPI` production adapter. Tests inject fakes.
- `apps/workbench/screens/` — one screen per view: overview, tools, findings,
  timeline, evidence, reports, settings. Detail screens are pushed on top of lists
  (Esc returns).
- `apps/workbench/widgets/common.py` — shared widgets (header/footer bars, empty
  state, key hint).
- `apps/workbench/filters.py` — pure filtering/sorting/search helpers tested
  independently with synthetic view models (T-02-08).
- `apps/workbench/css/app.css` — styling; focus indicators and contrast.
- `apps/workbench/keybindings.py` — single source of truth for the key map.

Screens never import collector functions from `modules/**`; they call `CoreAPI`
methods only. In production `MacSOCCoreAPI` wraps agent-01's core modules; in
tests a `FakeCoreAPI` (in `apps/workbench/tests/fakes.py`) provides deterministic
data.

## Accessibility considerations

Recorded here per the domain rules:

- **Keyboard reachable everywhere**: every view is reachable via the `1`–`7` global
  bindings, `/` focuses search, `Tab`/`Shift-Tab` move focus, `Esc` pops overlays,
  `q`/`ctrl-c` quit. No mouse required.
- **Visible focus**: focusable widgets show a thick high-contrast border
  (`#38bdf8` on slate) when focused; never color alone.
- **Readable contrast**: slate-900 background with near-white foreground; muted
  secondary text still contrasts against its context.
- **No color-only severity encoding**: severity badges pair an icon/label with color
  (see `.severity-badge` in `css/app.css`), so severity is never communicated by
  color alone. Integrity states (verified/tampered/missing) are shown as explicit
  text labels plus a count in the status line.
- **Honest empty states**: lists show an explanatory `EmptyState` message instead of
  a blank screen when there are no results.
- **Scrollable regions** reserve space for scrollbars so content is not clipped.

## Running

```
python -m apps.workbench
```

Requires `textual>=0.86.0` (declared in `pyproject.toml`). The app imports concrete
core modules only inside `MacSOCCoreAPI`; the widget tree and screens depend on the
`CoreAPI` protocol so they can be tested with fakes.

## Tests

Run only the workbench scope (never bare pytest):

```
python -m pytest apps/workbench/tests -q
```

All core APIs are mocked; no live system, filesystem, or module collector is
touched.

## Keybindings (global)

See `apps/workbench/keybindings.py`. Summary: `1`–`7` views, `/` search, `?` help,
`Esc` back, `Enter` open detail, `Tab`/`Shift-Tab` focus, `j`/`k`/`J`/`K`/`gg`/`G`
list navigation, `f` filter, `s` sort, `c` clear filter, `r` refresh, `q` quit,
`ctrl-q` force quit.
