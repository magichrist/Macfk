"""Tests for the Module Manager (T-01-01).

Synthetic fixtures live in this test directory; nothing depends on the
developer's live Mac.
"""

import asyncio
from datetime import UTC
from pathlib import Path

from core.contracts import ModuleResult
from core.contracts.enums import ModuleStatus
from core.execution.engine import ExecutionEngine
from core.module_manager.manager import ModuleManager
from core.permissions.context import PermissionContext

FIXTURES = Path(__file__).parent / "fixtures" / "modules"


def _run(coro):
    return asyncio.run(coro)


def _manifest(root="optional", fda="optional", tools=None):
    from core.contracts.manifest_loader import (
        Execution,
        ModuleManifest,
        Permissions,
        Platform,
    )

    return ModuleManifest(
        id="t_mod",
        name="TMod",
        version="1.0.0",
        description="t",
        platform=Platform(os="macos", architectures=["arm64", "x86_64"]),
        execution=Execution(mode="snapshot", read_only=True, timeout=30),
        permissions=Permissions(root=root, full_disk_access=fda),
        dependencies=tools or [],
        outputs=["observation"],
    )


def _good_module_instance():
    from datetime import datetime

    from core.contracts import ModuleResult, Observation

    now = datetime.now(UTC).isoformat()

    class _Good:
        def describe(self):
            return {"id": "t_mod"}

        async def run(self, context, options):
            return ModuleResult(
                module_id="t_mod",
                module_version="1.0.0",
                started_at=now,
                completed_at=now,
                status=ModuleStatus.SUCCESS,
                observations=[
                    Observation(
                        observation_id="obs-1",
                        module_id="t_mod",
                        source="test",
                        timestamp=now,
                        object_type="test",
                        object_identifier="1",
                        attributes={},
                    )
                ],
                findings=[],
                evidence=[],
                warnings=[],
                errors=[],
                collection_gaps=[],
                statistics={},
            )

    return _Good()


def _failing_module_instance():
    class _Bad:
        def describe(self):
            return {"id": "bad_mod"}

        async def run(self, context, options):
            raise RuntimeError("boom")

    return _Bad()


def test_discovers_valid_module() -> None:
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    descriptors = manager.discover(FIXTURES)
    ids = {d.module_id for d in descriptors}
    assert "good_mod" in ids
    good = manager.get("good_mod")
    assert good is not None
    assert good.healthy
    assert good.load_error is None
    assert good.manifest.id == "good_mod"


def test_malformed_manifest_skipped_with_clear_error() -> None:
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    manager.discover(FIXTURES)
    bad = manager.get("bad_mod")
    assert bad is not None
    assert bad.load_error is not None
    assert not bad.healthy
    # discovery did not crash; the good module still loaded
    assert manager.get("good_mod") is not None


def test_one_failing_module_does_not_stop_others() -> None:
    engine = ExecutionEngine()
    manager = ModuleManager(engine, PermissionContext())
    manager.register("good_mod", _good_module_instance(), _manifest())
    manager.register("bad_mod", _failing_module_instance(), _manifest())
    good = _run(
        manager.run(
            "good_mod", context={"module_id": "good_mod", "module_version": "1.0.0"}
        )
    )
    bad = _run(
        manager.run(
            "bad_mod", context={"module_id": "bad_mod", "module_version": "1.0.0"}
        )
    )
    assert good.status == ModuleStatus.SUCCESS
    assert bad.status == ModuleStatus.FAILED
    assert any("boom" in e for e in bad.errors)


def test_can_launch_unknown_module() -> None:
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    ok, issues = manager.can_launch("no_such_module")
    assert ok is False
    assert "unknown module" in issues[0]


def test_check_compatibility_rejects_wrong_os_and_arch() -> None:
    from core.contracts.manifest_loader import (
        Execution,
        ModuleManifest,
        Permissions,
        Platform,
    )

    # model_construct bypasses pydantic validation so we can simulate a
    # non-macos manifest (the model itself restricts os to macos).
    m = ModuleManifest.model_construct(
        id="x",
        name="X",
        version="1.0.0",
        description="d",
        platform=Platform.model_construct(os="linux", architectures=["x86_64"]),
        execution=Execution(mode="snapshot", read_only=True, timeout=30),
        permissions=Permissions(root="unavailable", full_disk_access="unavailable"),
        dependencies=[],
        outputs=["observation"],
    )
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    issues = manager.check_compatibility(m)
    assert any("unsupported OS" in i for i in issues)


def test_check_compatibility_rejects_wrong_architecture() -> None:
    from core.contracts.manifest_loader import (
        Execution,
        ModuleManifest,
        Permissions,
        Platform,
    )

    m = ModuleManifest(
        id="x",
        name="X",
        version="1.0.0",
        description="d",
        platform=Platform(os="macos", architectures=["x86_64"]),
        execution=Execution(mode="snapshot", read_only=True, timeout=30),
        permissions=Permissions(root="unavailable", full_disk_access="unavailable"),
        dependencies=[],
        outputs=["observation"],
    )
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    issues = manager.check_compatibility(m)
    # This host is Apple Silicon (arm64); an x86_64-only manifest is incompatible.
    import platform as _platform

    host = {"arm64": "arm64", "aarch64": "arm64"}.get(
        _platform.machine().lower(), _platform.machine().lower()
    )
    if host == "arm64":
        assert any("architecture" in i for i in issues)


def test_check_dependencies_reports_missing_tool() -> None:
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    missing = manager.check_dependencies(
        _manifest(tools=["this_tool_is_not_installed_xyz"])
    )
    assert "this_tool_is_not_installed_xyz" in missing


def test_missing_permissions_reports_required_unavailable() -> None:
    ctx = PermissionContext()
    ctx.record_availability("root", False)
    manager = ModuleManager(ExecutionEngine(), ctx)
    missing = manager.missing_permissions(_manifest(root="required"))
    assert missing == ["root"]


def test_run_success() -> None:
    engine = ExecutionEngine()
    manager = ModuleManager(engine, PermissionContext())
    manager.register("t_mod", _good_module_instance(), _manifest())
    result = _run(
        manager.run("t_mod", context={"module_id": "t_mod", "module_version": "1.0.0"})
    )
    assert result.status == ModuleStatus.SUCCESS
    assert len(result.observations) == 1
    assert result.observations[0].observation_id == "obs-1"


def test_run_required_permission_missing_returns_partial_with_gap() -> None:
    ctx = PermissionContext()
    ctx.record_availability("root", False)
    engine = ExecutionEngine()
    manager = ModuleManager(engine, ctx)
    manager.register("t_mod", _good_module_instance(), _manifest(root="required"))
    result = _run(
        manager.run("t_mod", context={"module_id": "t_mod", "module_version": "1.0.0"})
    )
    assert result.status == ModuleStatus.PARTIAL
    assert any(g.required_permission == "root" for g in result.collection_gaps)


def test_validate_result_valid_returns_empty() -> None:
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    # Build a valid result directly.
    from datetime import datetime

    now = datetime.now(UTC).isoformat()
    valid = ModuleResult(
        module_id="t_mod",
        module_version="1.0.0",
        started_at=now,
        completed_at=now,
        status=ModuleStatus.SUCCESS,
        observations=[],
        findings=[],
        evidence=[],
        warnings=[],
        errors=[],
        collection_gaps=[],
        statistics={},
    )
    assert manager.validate_result(valid) == []


def test_health_counts() -> None:
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    manager.register("a", _good_module_instance(), _manifest())
    manager.register("b", _failing_module_instance(), _manifest())
    health = manager.health()
    assert health["modules"] == 2
    assert "a" in health["ids"]
    assert "b" in health["ids"]
