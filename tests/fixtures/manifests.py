"""Synthetic manifest builders for tests.

Builds :class:`ModuleManifest` instances that validate against the frozen
module-manifest schema, using only synthetic values.
"""

from __future__ import annotations

from core.contracts import ModuleManifest


def make_manifest(**overrides) -> ModuleManifest:
    """Build a synthetic, schema-valid :class:`ModuleManifest`."""
    data = {
        "id": "synthetic_mod",
        "name": "Synthetic Module",
        "version": "1.0.0",
        "description": "A fixture-only module for harness tests.",
        "platform": {
            "os": "macos",
            "architectures": ["arm64", "x86_64"],
            "minimum_macos": "14.0",
        },
        "execution": {"mode": "snapshot", "read_only": True, "timeout": 30},
        "permissions": {
            "root": "optional",
            "full_disk_access": "optional",
            "tcc": [],
            "entitlements": [],
            "notes": "Synthetic module; no real permissions required.",
        },
        "dependencies": [],
        "outputs": ["observation"],
    }
    data.update(overrides)
    return ModuleManifest.model_validate(data)
