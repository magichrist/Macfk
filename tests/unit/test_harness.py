"""Tests for the shared test harness helpers (tests/fixtures/).

These tests exercise the fake permission context, fake subprocess runner, and
fake module. Nothing spawns a real process or queries the live system.
"""

import asyncio

from core.contracts import ModuleResult, ModuleStatus
from core.execution.subprocess_runner import SubprocessResult
from tests.fixtures import (
    FakeModule,
    FakePermissionContext,
    FakeSubprocessRunner,
    make_manifest,
    make_module,
    make_module_result,
)


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# FakeSubprocessRunner
# ---------------------------------------------------------------------------


def test_fake_subprocess_runner_returns_default_success() -> None:
    runner = FakeSubprocessRunner()
    result = _run(runner.run_command(["echo", "hi"]))
    assert isinstance(result, SubprocessResult)
    assert result.exit_code == 0
    assert result.timed_out is False
    assert result.stdout == "synthetic output\n"
    assert result.error is None


def test_fake_subprocess_runner_records_every_invocation() -> None:
    runner = FakeSubprocessRunner()
    _run(runner.run_command(["ps", "-ax"], timeout=10.0, max_output=4096))
    assert len(runner.calls) == 1
    call = runner.calls[0]
    assert call["command"] == ["ps", "-ax"]
    assert call["timeout"] == 10.0
    assert call["max_output"] == 4096
    assert call["capture_version"] is False


def test_fake_subprocess_runner_uses_argument_arrays_only() -> None:
    # Commands are always lists; no shell interpretation surface exists.
    runner = FakeSubprocessRunner()
    _run(runner.run_command(["/bin/sh", "-c", "echo injected"]))
    assert runner.calls[0]["command"] == ["/bin/sh", "-c", "echo injected"]


def test_fake_subprocess_runner_returns_queued_results_in_order() -> None:
    runner = FakeSubprocessRunner()
    runner.queue = [
        SubprocessResult(
            command=["a"],
            exit_code=0,
            stdout="one",
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        ),
        SubprocessResult(
            command=["b"],
            exit_code=1,
            stdout="",
            stderr="boom",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.2,
        ),
    ]
    first = _run(runner.run_command(["a"]))
    second = _run(runner.run_command(["b"]))
    assert first.stdout == "one"
    assert second.exit_code == 1
    assert second.stderr == "boom"
    assert len(runner.queue) == 0


# ---------------------------------------------------------------------------
# FakePermissionContext
# ---------------------------------------------------------------------------


def test_fake_permission_context_defaults_to_nothing_granted() -> None:
    ctx = FakePermissionContext()
    assert ctx.is_available("root") is False
    assert ctx.is_available("full_disk_access") is False


def test_fake_permission_context_record_availability() -> None:
    ctx = FakePermissionContext()
    ctx.record_availability("root", True)
    assert ctx.is_available("root") is True
    ctx.record_availability("root", False)
    assert ctx.is_available("root") is False


def test_fake_permission_context_snapshot_is_a_copy() -> None:
    ctx = FakePermissionContext({"root": False})
    snap = ctx.availability_snapshot()
    snap["root"] = True
    assert ctx.is_available("root") is False


def test_fake_permission_context_can_proceed_with_all_optional() -> None:
    ctx = FakePermissionContext({"root": False, "full_disk_access": False})
    manifest = make_manifest()  # root and full_disk_access are optional
    ok, missing = ctx.can_proceed(manifest)
    assert ok is True
    assert missing == []


def test_fake_permission_context_blocks_on_missing_required() -> None:
    ctx = FakePermissionContext({"root": False, "full_disk_access": True})
    manifest = make_manifest(
        permissions={
            "root": "required",
            "full_disk_access": "optional",
            "tcc": [],
            "entitlements": [],
            "notes": "x",
        }
    )
    ok, missing = ctx.can_proceed(manifest)
    assert ok is False
    assert "root" in missing
    assert "full_disk_access" not in missing


def test_fake_permission_context_missing_required_matches_manifest() -> None:
    ctx = FakePermissionContext({})
    manifest = make_manifest(
        permissions={
            "root": "required",
            "full_disk_access": "required",
            "tcc": [],
            "entitlements": [],
            "notes": "x",
        }
    )
    assert set(ctx.missing_required(manifest)) == {"root", "full_disk_access"}


def test_fake_permission_context_gap_for() -> None:
    ctx = FakePermissionContext()
    gap = ctx.gap_for(
        resource="/var/log/system.log",
        reason="Unavailable without root",
        required_permission="root",
    )
    assert gap.resource == "/var/log/system.log"
    assert gap.required_permission == "root"


# ---------------------------------------------------------------------------
# FakeModule (SecurityModule protocol)
# ---------------------------------------------------------------------------


def test_fake_module_describe_returns_metadata() -> None:
    mod = FakeModule()
    desc = mod.describe()
    assert desc["id"] == "synthetic_mod"
    assert desc["execution"]["read_only"] is True
    assert desc["platform"]["os"] == "macos"


def test_fake_module_run_returns_success_module_result() -> None:
    mod = FakeModule()
    result = _run(mod.run({}, {}))
    assert isinstance(result, ModuleResult)
    assert result.status == ModuleStatus.SUCCESS
    assert result.module_id == "synthetic_mod"


def test_fake_module_run_records_each_call() -> None:
    mod = FakeModule()
    _run(mod.run({"module_id": "x"}, {"detection": False}))
    assert len(mod.calls) == 1
    assert mod.calls[0]["context"]["module_id"] == "x"
    assert mod.calls[0]["options"]["detection"] is False


def test_fake_module_uses_custom_result() -> None:
    custom = make_module_result(status=ModuleStatus.PARTIAL)
    mod = FakeModule(result=custom)
    result = _run(mod.run({}, {}))
    assert result is custom
    assert result.status == ModuleStatus.PARTIAL


def test_fake_module_raise_on_run_propagates() -> None:
    mod = FakeModule(raise_on_run=True)
    raised = False
    try:
        _run(mod.run({}, {}))
    except RuntimeError:
        raised = True
    assert raised is True


def test_make_module_shortcut() -> None:
    mod = make_module(module_id="custom_mod", raise_on_run=True)
    assert mod.module_id == "custom_mod"
    assert mod.raise_on_run is True
