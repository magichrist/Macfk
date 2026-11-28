"""Tests for the Launcher CLI (T-01-13).

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import asyncio
import json
from pathlib import Path

import jsonschema
from typer.testing import CliRunner

from apps.launcher.example_module.module import ExampleModule
from apps.launcher.main import app
from core.contracts.enums import ModuleStatus

RUNNER = CliRunner()
LAUNCHER_DIR = (
    Path(__file__).resolve().parents[1]
)  # apps/launcher (contains example_module)
SCHEMAS = Path(__file__).resolve().parents[3] / "schemas"


def _schema_store() -> dict:
    store = {}
    for path in sorted(SCHEMAS.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        sid = data.get("$id")
        if sid:
            store[sid] = data
    return store


def test_list_includes_example_module() -> None:
    result = RUNNER.invoke(app, ["list", "--modules-dir", str(LAUNCHER_DIR)])
    assert result.exit_code == 0, result.output
    assert "example_mod" in result.output
    assert "1.0.0" in result.output


def test_list_unknown_directory() -> None:
    result = RUNNER.invoke(app, ["list", "--modules-dir", "/nonexistent/path"])
    assert result.exit_code == 0, result.output
    assert "No modules found" in result.output


def test_run_example_module() -> None:
    result = RUNNER.invoke(
        app, ["run", "example_mod", "--modules-dir", str(LAUNCHER_DIR)]
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["module_id"] == "example_mod"
    assert data["status"] == "SUCCESS"
    assert len(data["observations"]) >= 1
    assert len(data["findings"]) >= 1
    assert len(data["evidence"]) >= 1
    # The result validates against the frozen module_result schema.
    schema = json.loads(
        (SCHEMAS / "module_result.schema.json").read_text(encoding="utf-8")
    )
    validator_cls = jsonschema.validators.validator_for(schema)
    resolver = jsonschema.RefResolver.from_schema(schema, store=_schema_store())
    validator = validator_cls(schema, resolver=resolver)
    validator.validate(data)


def test_run_unknown_module() -> None:
    result = RUNNER.invoke(app, ["run", "no_such_module"])
    assert result.exit_code != 0
    assert "unknown module" in result.output


def test_example_module_returns_schema_valid_result() -> None:
    module = ExampleModule()

    async def _go():
        return await module.run(
            context={"module_id": "example_mod", "module_version": "1.0.0"},
            options={},
        )

    result = asyncio.run(_go())
    assert result.status == ModuleStatus.SUCCESS
    assert result.module_id == "example_mod"
    assert len(result.observations) == 1
    assert len(result.findings) == 1
    assert len(result.evidence) == 1
    assert result.observations[0].evidence_reference == "example:e-1"
    assert result.findings[0].evidence_references == ["example:e-1"]
    schema = json.loads(
        (SCHEMAS / "module_result.schema.json").read_text(encoding="utf-8")
    )
    validator_cls = jsonschema.validators.validator_for(schema)
    resolver = jsonschema.RefResolver.from_schema(schema, store=_schema_store())
    validator = validator_cls(schema, resolver=resolver)
    validator.validate(result.model_dump())
