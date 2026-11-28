"""Runtime permission context (First.md §11, Level 0-3 model).

Tracks which permissions are currently granted, maps each to a privilege level,
and reports which *required* permissions are missing so the execution layer can
return PARTIAL with a collection gap instead of silently succeeding with
incomplete coverage.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from core.contracts import CollectionGap, ModuleManifest
from core.contracts.manifest_loader import missing_permissions


def permission_level(permission: str) -> int:
    """Map a permission name to its privilege level (0-3, First.md §11).

    Level 0 — user-level, no elevation.
    Level 1 — optional root.
    Level 2 — user-granted privacy access (Full Disk Access, TCC).
    Level 3 — native system extension.
    """
    p = permission.lower()
    if p == "root":
        return 1
    if p == "full_disk_access":
        return 2
    if p.startswith("tcc:"):
        return 2
    if p.startswith("entitlement:"):
        return 3
    return 0


@dataclass
class PermissionContext:
    """Inspectable record of runtime permission availability."""

    _availability: dict[str, bool] = field(default_factory=dict)
    _levels: dict[str, int] = field(default_factory=dict)

    def record_availability(self, permission: str, granted: bool) -> None:
        """Record whether a permission is currently granted (explicit, never implicit)."""
        self._availability[permission] = bool(granted)
        self._levels[permission] = permission_level(permission)

    def is_available(self, permission: str) -> bool:
        return bool(self._availability.get(permission, False))

    def level(self, permission: str) -> int:
        return self._levels.get(permission, permission_level(permission))

    def availability_snapshot(self) -> dict[str, bool]:
        """Return a copy so callers cannot mutate internal state."""
        return dict(self._availability)

    def missing_required(self, manifest: ModuleManifest) -> list[str]:
        """Declared *required* permissions that are currently unavailable."""
        return missing_permissions(manifest, self._availability)

    def can_proceed(self, manifest: ModuleManifest) -> tuple[bool, list[str]]:
        """Return ``(ok, missing_required_permissions)`` for a manifest."""
        missing = self.missing_required(manifest)
        return (len(missing) == 0, missing)

    def gap_for(
        self,
        resource: str,
        reason: str,
        required_permission: str | None = None,
    ) -> CollectionGap:
        """Build a :class:`CollectionGap` for an uninspectable resource."""
        return CollectionGap(
            resource=resource,
            reason=reason,
            required_permission=required_permission,
        )

    def requires_elevation(self, manifest: ModuleManifest) -> bool:
        """True if the manifest needs privileges beyond Level 0.

        A permission declared ``unavailable`` is treated as not needed (level 0);
        ``required``/``optional`` use the permission's intrinsic level.
        """

        def req_level(perm_name: str, declared: str) -> int:
            if declared == "unavailable":
                return 0
            return permission_level(perm_name)

        levels = [
            req_level("root", manifest.permissions.root),
            req_level("full_disk_access", manifest.permissions.full_disk_access),
            *(permission_level(t) for t in manifest.permissions.tcc),
            *(permission_level(e) for e in manifest.permissions.entitlements),
        ]
        return any(level >= 1 for level in levels)
