# MacSOC

Local-first, read-only macOS security investigation workbench. Python orchestrates
modules, detection, storage, and reporting; Swift handles native macOS APIs.
Supports Apple Silicon and Intel. No blocking, authorization decisions, file
deletion, or automatic remediation.

## Setup

```sh
scripts/dev_setup.sh          # creates .venv, installs the package + `macfk` command
```

Requires Python 3.12+. The pinned `.venv` is authoritative; use `.venv/bin/macfk`
or `.venv/bin/python -m macfk` for every command below.

## Usage — one command controls everything

```sh
macfk                      # launch the keyboard-driven Textual workbench (TUI)
macfk tui                  # same, explicit
macfk modules              # list the 16 investigation modules + health
macfk run proc_hunter      # run one module by id; prints a ModuleResult as JSON
macfk validate             # validate every manifest against the frozen schema
macfk doctor               # health: modules, DB integrity, permissions
macfk findings             # list findings (--severity, --module, --search)
macfk evidence             # list collected evidence (--source)
macfk reports              # list report types, or: macfk reports module -o r.json
macfk config               # effective paths and palette (no secrets)
macfk --version
```

Available module ids: `system_profiler`, `proc_hunter`, `persistence_hunter`,
`account_hunter`, `net_hunter`, `log_hunter`, `device_hunter`, `malware_hunter`,
`file_hunter`, `browser_hunter`, `privacy_hunter`, `hardening_audit`,
`extension_hunter`, `vuln_hunter`, `forensic_kit`, `data_guard`. Manifests
(permissions, options, read-only execution) live in `modules/<name>/manifest.yaml`.

**Workbench keys:** `1`–`7` switch views (overview/tools/findings/timeline/evidence/
reports/settings), `/` focuses search, `Tab` cycles focus, `Esc` backs out,
`Enter` opens detail, `q` quits. The TUI uses the TUI-Maker palette — no blue,
borders in structural pink, focus in amber.

**Native components** (optional, independent track): see
`native/docs/native-install.md`. Endpoint Security collection is notification-only.

## Layout

- `macfk/` — unified CLI + shared TUI palette (`design.py`).
- `schemas/`, `core/contracts/` — frozen JSON schemas and shared module interface.
- `core/` — module manager, execution, storage, detection, findings, event bus.
- `modules/`, `rules/` — investigation modules and declarative YAML detection rules.
- `apps/workbench/` — Textual TUI; `apps/launcher/` — legacy module runner.
- `native/`, `integrations/` — Swift components and third-party adapters.
- `docs/First.md` — full product specification; `docs/plans/` — execution plans.

## Development

```sh
scripts/test.sh core/contracts/   # scoped tests: always pass an explicit path
ruff check .                      # lint
ruff format .                     # formatting
.venv/bin/python -m pytest -q     # full suite (release validation only)
```

Write synthetic fixtures only — never use the developer's Mac as test data.
See `CONTRIBUTING.md` for ownership/test conventions.

## License

MIT — see `LICENSE`.
