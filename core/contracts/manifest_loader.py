"""Module manifest loader (agent-00 owned contract helper).

Loads a module ``manifest.yaml``, validates it against
``schemas/module_manifest.schema.json``, and returns a :class:`ModuleManifest`.

Permission fields in a manifest are *descriptive*: they document what the
module needs. Runtime enforcement (refusing to run without a required
permission, or reporting PARTIAL with a collection gap) is performed by the
execution layer (agent-01) using :func:`missing_permissions`. This helper
purely computes which declared permissions are absent from a supplied
availability map so the execution layer cannot forget to check them.
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import yaml
from pydantic import BaseModel, Field

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = REPO_ROOT / "schemas"

SEMVER_PATTERN = r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$"
ID_PATTERN = r"^[a-z][a-z0-9_]*$"


class Platform(BaseModel):
    os: str = Field(pattern=r"^macos$")
    architectures: list[str] = Field(min_length=1)
    minimum_macos: str | None = None


class Execution(BaseModel):
    mode: str = Field(pattern=r"^(snapshot|continuous)$")
    read_only: bool
    timeout: int = Field(ge=1)


class Permissions(BaseModel):
    root: str = Field(pattern=r"^(required|optional|unavailable)$")
    full_disk_access: str = Field(pattern=r"^(required|optional|unavailable)$")
    tcc: list[str] = Field(default_factory=list)
    entitlements: list[str] = Field(default_factory=list)
    notes: str = ""


class ModuleManifest(BaseModel):
    id: str = Field(pattern=ID_PATTERN)
    name: str
    version: str = Field(pattern=SEMVER_PATTERN)
    description: str
    platform: Platform
    execution: Execution
    permissions: Permissions
    dependencies: list[str] = Field(default_factory=list)
    outputs: list[str] = Field(min_length=1)


_MANIFEST_SCHEMA = json.loads((SCHEMAS / "module_manifest.schema.json").read_text())


def load_manifest(path: str | Path) -> ModuleManifest:
    """Load and validate a manifest YAML file against the frozen schema."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: manifest must be a YAML mapping")
    jsonschema.validate(data, _MANIFEST_SCHEMA)
    return ModuleManifest.model_validate(data)


def missing_permissions(
    manifest: ModuleManifest, available: dict[str, bool]
) -> list[str]:
    """Return declared permissions that are unavailable at runtime.

    ``available`` maps permission names (e.g. ``"root"``, ``"full_disk_access"``)
    to whether they are currently granted. The execution layer must call this
    before running a module and report any missing *required* permission as a
    PARTIAL result with a collection gap — never as silent success.
    """
    missing: list[str] = []
    declared = {
        "root": manifest.permissions.root,
        "full_disk_access": manifest.permissions.full_disk_access,
    }
    for name, level in declared.items():
        if level == "required" and not available.get(name, False):
            missing.append(name)
    return missing
