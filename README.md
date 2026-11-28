# MacSOC

Local-first, read-only macOS security investigation workbench. Python orchestrates
modules, detection, storage, and reporting; Swift handles native macOS APIs.
Supports Apple Silicon and Intel. No blocking, authorization decisions, file
deletion, or automatic remediation.

## Setup

```sh
scripts/dev_setup.sh          # creates .venv and installs the package + dev deps
```

Requires Python 3.12+. Use the pinned `.venv/bin/python` for all commands below.

## Usage

**Interactive workbench** (keyboard-driven Textual TUI):

```sh
.venv/bin/python -m apps.workbench
```

**Launcher CLI** — list modules or run one by id (no full scan):

```sh
.venv/bin/python -m apps.launcher list
.venv/bin/python -m apps.launcher run proc_hunter
```

Available module ids: `system_profiler`, `proc_hunter`, `persistence_hunter`,
`account_hunter`, `net_hunter`, `log_hunter`, `device_hunter`, `malware_hunter`,
`file_hunter`, `browser_hunter`, `privacy_hunter`, `hardening_audit`,
`extension_hunter`, `vuln_hunter`, `forensic_kit`, `data_guard`. Each run prints
a schema-valid `ModuleResult` as JSON. Module manifests (permissions, options,
read-only execution) live in `modules/<name>/manifest.yaml`.

**Native components** (optional, independent track): see
`native/docs/native-install.md`. Endpoint Security collection is notification-only.

## Layout

- `schemas/`, `core/contracts/` — frozen JSON schemas and shared module interface.
- `core/` — module manager, execution, storage, detection, findings, event bus.
- `modules/`, `rules/` — investigation modules and declarative YAML detection rules.
- `apps/workbench/`, `apps/launcher/` — TUI and CLI.
- `native/`, `integrations/` — Swift components and third-party adapters.
- `docs/First.md` — full product specification; `docs/plans/` — execution plans.

## Development

```sh
scripts/test.sh core/contracts/   # scoped tests: always pass an explicit path
scripts/lint.sh                   # shell-script checks
ruff check .                      # Python lint
ruff format .                     # Python formatting
.venv/bin/python -m pytest -q     # full suite (release validation only)
```

Write synthetic fixtures only — never use the developer's Mac as test data.
See `CONTRIBUTING.md` for ownership/test conventions.

## License

MIT — see `LICENSE`.
