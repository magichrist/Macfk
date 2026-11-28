# MacSOC Development Guide

**Owner:** agent-10 (QA and Security Engineering)
**Describes:** implemented behavior and the test harness only. Does not describe
unimplemented features.

## 1. Repository layout

- `core/` — shared platform: module manager, execution engine, permissions,
  event bus, normalization, storage, findings, evidence, reporting, detection,
  correlation, threat intel, baselines, contracts.
- `modules/` — 16 independent investigation modules, each with `module.py`,
  `manifest.yaml`, `collector.py`, `detections.py`, `normalizer.py`, `config.yaml`,
  `sample_output.json`, and its own `tests/`.
- `rules/` — declarative YAML detection rules per investigation area.
- `integrations/` — optional third-party integrations (YARA, ClamAV, osquery,
  Santa, Objective-See, VirusTotal).
- `native/` — native macOS Endpoint Security system extension (agent-09).
- `apps/` — workbench TUI and launcher CLI.
- `tests/` — agent-10 shared harness, fixtures, and cross-cutting suites
  (unit, integration, regression, permissions, performance).
- `schemas/` — frozen JSON schemas for manifests, observations, findings,
  evidence, module results (agent-00 owned, read-only).
- `scripts/` — agent-00 owned tooling.

## 2. Module contract (frozen)

Every module implements `core.contracts.protocol.SecurityModule`:

```python
class SecurityModule(Protocol):
    def describe(self) -> dict[str, str]: ...
    async def run(self, context, options) -> ModuleResult: ...
```

Modules must import finding/observation/evidence structures from
`core.contracts.models` and must never invent their own structure.

## 3. Test harness and fixtures (agent-10, T-10-01)

Shared synthetic fixtures live in `tests/fixtures/`:

- `tests/fixtures/models.py` — builders for `Observation`, `Finding`, `Evidence`,
  `CollectionGap`, `IOC`, `ModuleResult`.
- `tests/fixtures/permissions.py` — `FakePermissionContext` (in-memory, never
  queries the OS).
- `tests/fixtures/subprocess.py` — `FakeSubprocessRunner` (deterministic, never
  spawns a real process).
- `tests/fixtures/manifests.py` — `make_manifest()` (schema-valid synthetic
  manifest).
- `tests/fixtures/modules.py` — `FakeModule` (SecurityModule protocol double).
- `tests/conftest.py` — shared pytest fixtures.

All values are synthetic; nothing reads the live macOS system. Fixtures are
reusable by module agents within their own owned test directories.

## 4. Running tests (agent-10 scope)

```bash
python -m pytest tests/unit -q
python -m pytest tests/integration -q
python -m pytest tests/regression -q
python -m pytest tests/permissions -q
python -m pytest tests/performance -q
```

Module agents run their own module test directories (see
`registry/ownership.json`). Never run bare `pytest` during development.

## 5. Adding a module

1. Create `modules/<name>/` with `module.py` implementing `SecurityModule` and
   `manifest.yaml` validated against `schemas/module_manifest.schema.json`.
2. Declare permissions as `required`/`optional`/`unavailable`.
3. Implement read-only collection; report `PARTIAL` with `collection_gaps` for
   missing required permissions — never silent success.
4. Write tests in `modules/<name>/tests/` (module-agent owned).
5. Do not edit frozen files (`schemas/**`, `core/contracts/**`,
   `pyproject.toml`, etc.) — changes require agent-00 approval and an ADR.
