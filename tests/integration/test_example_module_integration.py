"""Integration tests for the full module lifecycle using the example module.

Exercises ``apps/launcher/example_module`` (agent-01 T-01-11) end-to-end through
the Module Manager and Execution Engine: discovery, manifest validation,
execution, observation/finding/evidence emission, evidence-reference resolution,
and error / partial-collection handling. No live Mac dependency.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import jsonschema
import yaml

from core.contracts import ModuleResult, ModuleStatus
from core.execution.engine import ExecutionEngine
from core.module_manager.manager import ModuleManager
from core.permissions.context import PermissionContext
from tests.fixtures import FakeModule, make_manifest, make_module_result

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_MODULE_DIR = REPO_ROOT / "apps" / "launcher" / "example_module"
SCHEMAS = REPO_ROOT / "schemas"


def _schema_store() -> dict:
    store: dict = {}
    for path in sorted(SCHEMAS.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        sid = data.get("$id")
        if sid:
            store[sid] = data
    return store


def _validate_against_schema(instance: dict, schema_name: str) -> None:
    schema = json.loads((SCHEMAS / schema_name).read_text(encoding="utf-8"))
    validator_cls = jsonschema.validators.validator_for(schema)
    resolver = jsonschema.RefResolver.from_schema(schema, store=_schema_store())
    validator = validator_cls(schema, resolver=resolver)
    validator.validate(instance)


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Discovery + manifest validation
# ---------------------------------------------------------------------------


def test_example_module_discovered_and_manifest_validates() -> None:
    manager = ModuleManager()
    descriptors = manager.discover(EXAMPLE_MODULE_DIR.parent)  # apps/launcher
    ids = {d.module_id for d in descriptors}
    assert "example_mod" in ids
    desc = manager.get("example_mod")
    assert desc is not None
    assert desc.manifest.id == "example_mod"
    assert desc.manifest.version == "1.0.0"
    assert desc.manifest.platform.os == "macos"
    assert desc.load_error is None


def test_example_module_manifest_validates_against_frozen_schema() -> None:
    # Validate the raw manifest YAML (as load_manifest does), not the pydantic
    # dump, because pydantic emits None for optional fields the schema only
    # constrains when present.
    manifest_path = EXAMPLE_MODULE_DIR / "manifest.yaml"
    data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    schema = json.loads(
        (SCHEMAS / "module_manifest.schema.json").read_text(encoding="utf-8")
    )
    validator_cls = jsonschema.validators.validator_for(schema)
    resolver = jsonschema.RefResolver.from_schema(schema, store=_schema_store())
    validator = validator_cls(schema, resolver=resolver)
    validator.validate(data)


# ---------------------------------------------------------------------------
# Execution end-to-end
# ---------------------------------------------------------------------------


def test_example_module_run_returns_schema_valid_success() -> None:
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    manager.discover(EXAMPLE_MODULE_DIR.parent)
    result = _run(
        manager.run(
            "example_mod",
            context={"module_id": "example_mod", "module_version": "1.0.0"},
            options={},
        )
    )
    assert isinstance(result, ModuleResult)
    assert result.status == ModuleStatus.SUCCESS
    assert result.module_id == "example_mod"
    assert result.module_version == "1.0.0"
    assert not result.errors
    violations = manager.validate_result(result)
    assert violations == [], violations
    _validate_against_schema(result.model_dump(), "module_result.schema.json")


def test_example_module_emits_observations_findings_evidence() -> None:
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    manager.discover(EXAMPLE_MODULE_DIR.parent)
    result = _run(
        manager.run(
            "example_mod",
            context={"module_id": "example_mod", "module_version": "1.0.0"},
            options={},
        )
    )
    assert len(result.observations) >= 1
    assert len(result.findings) >= 1
    assert len(result.evidence) >= 1
    assert result.statistics.get("artifacts_seen") == 1


def test_evidence_references_resolve() -> None:
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    manager.discover(EXAMPLE_MODULE_DIR.parent)
    result = _run(
        manager.run(
            "example_mod",
            context={"module_id": "example_mod", "module_version": "1.0.0"},
            options={},
        )
    )
    evidence_ids = {e.evidence_id for e in result.evidence}
    # Every observation's evidence reference, if any, points at stored evidence.
    for obs in result.observations:
        if obs.evidence_reference:
            assert obs.evidence_reference in evidence_ids
    # Every finding's evidence references point at stored evidence.
    for finding in result.findings:
        for ref in finding.evidence_references:
            assert ref in evidence_ids


# ---------------------------------------------------------------------------
# Error handling / failure isolation
# ---------------------------------------------------------------------------


def test_unknown_module_returns_failed_result() -> None:
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    manager.discover(EXAMPLE_MODULE_DIR.parent)
    result = _run(
        manager.run("no_such_module", context={"module_id": "no_such_module"})
    )
    assert result.status == ModuleStatus.FAILED
    assert result.errors
    assert "unknown module" in result.errors[0]


def test_module_that_raises_returns_failed_not_crash() -> None:
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    manager.register(
        "boom_mod", FakeModule(raise_on_run=True), make_manifest(id="boom_mod")
    )
    result = _run(
        manager.run(
            "boom_mod", context={"module_id": "boom_mod", "module_version": "1.0.0"}
        )
    )
    assert result.status == ModuleStatus.FAILED
    assert result.errors
    assert "synthetic module failure" in result.errors[0]


# ---------------------------------------------------------------------------
# Partial collection preserved
# ---------------------------------------------------------------------------


def test_partial_result_preserved_with_collection_gap() -> None:
    partial = make_module_result(
        status=ModuleStatus.PARTIAL,
        collection_gaps=[
            {
                "resource": "/var/log/system.log",
                "reason": "Unavailable without root",
                "required_permission": "root",
            }
        ],
    )
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    manager.register("gap_mod", FakeModule(result=partial), make_manifest(id="gap_mod"))
    result = _run(
        manager.run(
            "gap_mod", context={"module_id": "gap_mod", "module_version": "1.0.0"}
        )
    )
    assert result.status == ModuleStatus.PARTIAL
    assert len(result.collection_gaps) == 1
    assert result.collection_gaps[0].required_permission == "root"


def test_missing_required_permission_downgrades_to_partial() -> None:
    # Manifest requires root, but the permission context grants nothing.
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    manager.register(
        "root_mod",
        FakeModule(),
        make_manifest(
            id="root_mod",
            permissions={
                "root": "required",
                "full_disk_access": "optional",
                "tcc": [],
                "entitlements": [],
                "notes": "requires root",
            },
        ),
    )
    result = _run(
        manager.run(
            "root_mod", context={"module_id": "root_mod", "module_version": "1.0.0"}
        )
    )
    assert result.status == ModuleStatus.PARTIAL
    assert any(g.required_permission == "root" for g in result.collection_gaps)
