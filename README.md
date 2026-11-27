# MacSOC

Modular macOS Blue Team & Digital Forensics Workbench.

Local-first, modular, keyboard-driven security investigation toolkit for
macOS (Apple Silicon + Intel). Python orchestrates modules, detection,
reporting, and integrations; Swift handles native macOS APIs where required.

## Structure

- `schemas/` — frozen JSON schemas for module manifests, observations,
  events, findings, evidence, IOCs, detection rules, and module results.
- `core/contracts/` — frozen shared module interface:
  `SecurityModule`, `ModuleResult`, `Observation`, `Event`, `Finding`,
  `Evidence`, `IOC`, severity/confidence enums, and `CollectionGap`.
- `modules/` — independent investigation modules (one directory per module).
- `rules/` — declarative, versioned YAML detection rules.
- `native/` — Swift native components (Endpoint Security, ...).
- `integrations/` — third-party tool adapters (YARA, ClamAV, ...).
- `scripts/` — scoped test, lint, and dev-setup helpers.
- `docs/architecture/` — architecture, threat model, feasibility notes.
- `docs/adr/` — architecture decision records.

## Development

```sh
scripts/dev_setup.sh
scripts/test.sh core/contracts/
scripts/lint.sh
```

Tests must always target an explicit path — never run bare `pytest` while
other agents' code is incomplete. See `CONTRIBUTING.md` for the ownership
and DONE protocol, and `docs/First.md` for the full product specification.

## License

MIT — see `LICENSE`.
