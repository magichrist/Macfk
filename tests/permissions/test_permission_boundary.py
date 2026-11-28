"""Security tests for privilege boundaries (threat model #12: privileged helper compromise).

Verifies that required-but-unavailable permissions block execution, that
``unavailable`` permissions are never treated as required, and that collection
gaps are produced for uninspectable resources. Synthetic only; no live Mac.
"""

from core.contracts import ModuleManifest
from core.permissions.context import PermissionContext
from tests.fixtures import make_manifest


def _manifest_with(**overrides) -> ModuleManifest:
    return make_manifest(**overrides)


def test_required_permission_missing_blocks_proceed() -> None:
    ctx = PermissionContext()  # nothing granted
    manifest = _manifest_with(
        permissions={
            "root": "required",
            "full_disk_access": "optional",
            "tcc": [],
            "entitlements": [],
            "notes": "needs root",
        }
    )
    ok, missing = ctx.can_proceed(manifest)
    assert ok is False
    assert "root" in missing


def test_unavailable_permission_is_never_required() -> None:
    ctx = PermissionContext()  # nothing granted
    manifest = _manifest_with(
        permissions={
            "root": "unavailable",
            "full_disk_access": "unavailable",
            "tcc": [],
            "entitlements": [],
            "notes": "needs nothing",
        }
    )
    ok, missing = ctx.can_proceed(manifest)
    assert ok is True
    assert missing == []


def test_optional_permission_is_not_required() -> None:
    ctx = PermissionContext()  # nothing granted
    manifest = _manifest_with(
        permissions={
            "root": "optional",
            "full_disk_access": "optional",
            "tcc": [],
            "entitlements": [],
            "notes": "nothing required",
        }
    )
    ok, missing = ctx.can_proceed(manifest)
    assert ok is True
    assert missing == []


def test_all_required_granted_allows_proceed() -> None:
    ctx = PermissionContext()
    ctx.record_availability("root", True)
    manifest = _manifest_with(
        permissions={
            "root": "required",
            "full_disk_access": "optional",
            "tcc": [],
            "entitlements": [],
            "notes": "needs root",
        }
    )
    ok, missing = ctx.can_proceed(manifest)
    assert ok is True
    assert missing == []


def test_gap_for_produces_collection_gap() -> None:
    ctx = PermissionContext()
    gap = ctx.gap_for(
        resource="/var/log/system.log",
        reason="Unavailable without root",
        required_permission="root",
    )
    assert gap.resource == "/var/log/system.log"
    assert gap.required_permission == "root"
    assert gap.reason == "Unavailable without root"


def test_availability_snapshot_is_immutable_copy() -> None:
    ctx = PermissionContext()
    ctx.record_availability("root", True)
    snap = ctx.availability_snapshot()
    snap["root"] = False
    assert ctx.is_available("root") is True
    assert ctx._availability["root"] is True  # internal state untouched


def test_requires_elevation_reports_level_above_zero() -> None:
    ctx = PermissionContext()
    manifest = _manifest_with(
        permissions={
            "root": "required",
            "full_disk_access": "optional",
            "tcc": [],
            "entitlements": [],
            "notes": "needs root",
        }
    )
    assert ctx.requires_elevation(manifest) is True

    manifest2 = _manifest_with(
        permissions={
            "root": "unavailable",
            "full_disk_access": "unavailable",
            "tcc": [],
            "entitlements": [],
            "notes": "nothing",
        }
    )
    assert ctx.requires_elevation(manifest2) is False
