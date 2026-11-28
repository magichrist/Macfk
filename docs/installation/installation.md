# MacSOC Installation

**Owner:** agent-10 (QA and Security Engineering)
**Describes:** installation behavior as implemented. No product source modified.

## 1. Requirements

- macOS (Apple Silicon arm64 or Intel x86_64).
- Python 3.12+.
- The repository checked out locally.

Python dependencies (declared in `pyproject.toml`):

- `pydantic>=2.10,<3`
- `PyYAML>=6.0.1`
- `typer>=0.12.3`
- `textual>=0.86.0`

Dev dependencies (optional, for testing):

- `pytest>=8.0`
- `jsonschema>=4.20.0`

## 2. Install

From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Optional dev install:

```bash
pip install -e ".[dev]"
```

## 3. Running a module

The launcher CLI launches a single module by id (no full scan required):

```bash
python -m apps.launcher list            # list discoverable modules
python -m apps.launcher run example_mod # run the example module
```

Modules run read-only by default. A module that lacks a required permission
reports `PARTIAL` with an explicit `collection_gap` rather than failing
silently.

## 4. Permissions

MacSOC follows least-privilege execution. Some module metadata (e.g. other
users' processes, protected executable metadata, Full Disk Access–gated
locations) requires elevated or user-granted permissions. Missing access is
reported as `PARTIAL` with a `collection_gap` naming the required permission.
MacSOC never escalates privileges automatically and never modifies the host.

## 5. Verification

Run the agent-10 scoped suites:

```bash
python -m pytest tests/unit -q
python -m pytest tests/integration -q
python -m pytest tests/regression -q
python -m pytest tests/permissions -q
```

## 6. What is not installed by default

- The native Endpoint Security system extension (agent-09, phase-4) is
  optional and shipped separately.
- Third-party integrations (YARA, ClamAV, osquery, Santa, VirusTotal) are
  optional and only activated when the corresponding tool is present.
