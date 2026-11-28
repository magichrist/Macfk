"""Tests for the permission context (T-01-03)."""

from core.contracts import CollectionGap
from core.contracts.manifest_loader import (
    Execution,
    ModuleManifest,
    Permissions,
    Platform,
)
from core.permissions.context import PermissionContext, permission_level


def _manifest(root: str = "optional", fda: str = "optional") -> ModuleManifest:
    return ModuleManifest(
        id="test_mod",
        name="TestMod",
        version="1.0.0",
        description="a test module",
        platform=Platform(os="macos", architectures=["arm64"]),
        execution=Execution(mode="snapshot", read_only=True, timeout=30),
        permissions=Permissions(root=root, full_disk_access=fda),
        dependencies=[],
        outputs=["observation"],
    )


def test_record_and_check_availability() -> None:
    ctx = PermissionContext()
    ctx.record_availability("root", True)
    ctx.record_availability("full_disk_access", False)
    assert ctx.is_available("root") is True
    assert ctx.is_available("full_disk_access") is False


def test_no_silent_elevation() -> None:
    # A fresh context grants nothing; permissions must be explicitly recorded.
    ctx = PermissionContext()
    assert ctx.is_available("root") is False
    assert ctx.is_available("full_disk_access") is False
    assert ctx.is_available("tcc:ScreenRecording") is False


def test_snapshot_is_copy() -> None:
    ctx = PermissionContext()
    ctx.record_availability("root", True)
    snap = ctx.availability_snapshot()
    snap["root"] = False
    assert ctx.is_available("root") is True  # internal state unchanged


def test_permission_level_mapping() -> None:
    assert permission_level("root") == 1
    assert permission_level("full_disk_access") == 2
    assert permission_level("tcc:ScreenRecording") == 2
    assert (
        permission_level(
            "entitlement:com.apple.security.cs.allow-unsigned-executable-memory"
        )
        == 3
    )
    assert permission_level("unknown_permission") == 0


def test_missing_required_when_unavailable() -> None:
    ctx = PermissionContext()
    ctx.record_availability("root", False)
    assert ctx.missing_required(_manifest(root="required")) == ["root"]


def test_missing_required_when_available() -> None:
    ctx = PermissionContext()
    ctx.record_availability("root", True)
    assert ctx.missing_required(_manifest(root="required")) == []


def test_missing_required_optional_not_reported() -> None:
    ctx = PermissionContext()
    # Optional permissions that are unavailable are not "missing required".
    ctx.record_availability("full_disk_access", False)
    assert ctx.missing_required(_manifest(root="optional", fda="optional")) == []


def test_can_proceed() -> None:
    ctx = PermissionContext()
    ctx.record_availability("root", False)
    ok, missing = ctx.can_proceed(_manifest(root="required"))
    assert ok is False
    assert missing == ["root"]

    ctx.record_availability("root", True)
    ok, missing = ctx.can_proceed(_manifest(root="required"))
    assert ok is True
    assert missing == []


def test_collection_gap_fields() -> None:
    ctx = PermissionContext()
    gap = ctx.gap_for(
        resource="/private/var/db",
        reason="Full Disk Access not granted",
        required_permission="full_disk_access",
    )
    assert isinstance(gap, CollectionGap)
    assert gap.resource == "/private/var/db"
    assert gap.reason == "Full Disk Access not granted"
    assert gap.required_permission == "full_disk_access"


def test_requires_elevation_detects_privileged_manifest() -> None:
    ctx = PermissionContext()
    assert ctx.requires_elevation(_manifest(root="optional")) is True
    assert (
        ctx.requires_elevation(_manifest(root="unavailable", fda="unavailable"))
        is False
    )
