"""Synthetic (fake) permission context for tests.

Never queries the operating system. All availability is supplied synthetically,
so tests run identically on any machine regardless of real macOS permissions.
Mirrors :class:`core.permissions.context.PermissionContext` behavior using only
an in-memory map.
"""

from __future__ import annotations

from core.contracts import CollectionGap, ModuleManifest
from core.contracts.manifest_loader import missing_permissions


class FakePermissionContext:
    """In-memory record of synthetic permission availability."""

    def __init__(self, availability: dict[str, bool] | None = None) -> None:
        self._availability: dict[str, bool] = dict(availability or {})

    def record_availability(self, permission: str, granted: bool) -> None:
        """Record whether a permission is granted (explicit, never implicit)."""
        self._availability[permission] = bool(granted)

    def is_available(self, permission: str) -> bool:
        return bool(self._availability.get(permission, False))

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
