"""Module Manager (First.md §4.1).

Discovers modules by scanning a directory for ``manifest.yaml`` files, loads and
validates manifests against the frozen schema, checks compatibility and
external dependencies, reports missing permissions, launches modules through the
execution engine, validates returned :class:`ModuleResult`s, and isolates
failures so one failing module never stops the others.
"""

from __future__ import annotations

import importlib.util
import json
import platform as _platform
import shutil
import sys
import types
from dataclasses import dataclass, field
from datetime import UTC
from pathlib import Path
from typing import Any

import jsonschema

from core.contracts import CollectionGap, ModuleManifest, ModuleResult
from core.contracts.enums import ModuleStatus
from core.contracts.manifest_loader import load_manifest, missing_permissions
from core.execution.engine import ExecutionEngine
from core.permissions.context import PermissionContext

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = REPO_ROOT / "schemas"

MANIFEST_FILE = "manifest.yaml"
MODULE_FILE = "module.py"

# Current host architecture, normalized to manifest architecture values.
_HOST_ARCH = {
    "arm64": "arm64",
    "aarch64": "arm64",
    "x86_64": "x86_64",
    "amd64": "x86_64",
}.get(_platform.machine().lower(), _platform.machine().lower())


@dataclass
class ModuleDescriptor:
    """A discovered module and the outcome of its preflight checks."""

    module_id: str
    manifest: ModuleManifest
    directory: Path
    module_path: Path | None = None
    load_error: str | None = None
    compatible: bool = True
    compatibility_issues: list[str] = field(default_factory=list)
    deps_missing: list[str] = field(default_factory=list)
    permissions_missing: list[str] = field(default_factory=list)
    instance: Any = None  # loaded SecurityModule instance (cached)

    @property
    def healthy(self) -> bool:
        return self.load_error is None and self.compatible and not self.deps_missing

    @property
    def issues(self) -> list[str]:
        issues: list[str] = []
        if self.load_error:
            issues.append(f"load error: {self.load_error}")
        if not self.compatible:
            issues.extend(f"compatibility: {i}" for i in self.compatibility_issues)
        if self.deps_missing:
            issues.append(f"missing dependencies: {', '.join(self.deps_missing)}")
        if self.permissions_missing:
            issues.append(f"missing permissions: {', '.join(self.permissions_missing)}")
        return issues


class ModuleManager:
    def __init__(
        self,
        engine: ExecutionEngine | None = None,
        permission_context: PermissionContext | None = None,
    ):
        self._engine = engine or ExecutionEngine()
        self._permission_context = permission_context or PermissionContext()
        self._modules: dict[str, ModuleDescriptor] = {}

    # ------------------------------------------------------------------ discovery

    def discover(self, modules_dir: str | Path) -> list[ModuleDescriptor]:
        """Scan ``modules_dir`` for module directories containing ``manifest.yaml``.

        A malformed manifest is recorded as a load error and skipped; it never
        crashes discovery or prevents other modules from loading.
        """
        modules_dir = Path(modules_dir)
        found: list[ModuleDescriptor] = []
        if not modules_dir.is_dir():
            return found

        for child in sorted(modules_dir.iterdir()):
            if not child.is_dir():
                continue
            manifest_path = child / MANIFEST_FILE
            if not manifest_path.exists():
                continue
            descriptor = self._load_descriptor(child, manifest_path)
            if descriptor.module_id in self._modules:
                descriptor.load_error = (
                    f"duplicate module id {descriptor.module_id!r} already registered"
                )
                descriptor.compatible = False
            self._modules[descriptor.module_id] = descriptor
            found.append(descriptor)
        return found

    def _load_descriptor(
        self, directory: Path, manifest_path: Path
    ) -> ModuleDescriptor:
        manifest: ModuleManifest | None = None
        load_error: str | None = None
        try:
            manifest = load_manifest(manifest_path)
        except Exception as exc:
            load_error = f"{type(exc).__name__}: {exc}"

        descriptor = ModuleDescriptor(
            module_id=manifest.id if manifest else directory.name,
            manifest=manifest if manifest else _placeholder_manifest(directory.name),
            directory=directory,
            load_error=load_error,
        )

        if manifest is not None:
            module_path = directory / MODULE_FILE
            descriptor.module_path = module_path if module_path.exists() else None
            descriptor.compatibility_issues = self.check_compatibility(manifest)
            descriptor.compatible = not descriptor.compatibility_issues
            descriptor.deps_missing = self.check_dependencies(manifest)
            descriptor.permissions_missing = self.missing_permissions(manifest)

        return descriptor

    # ------------------------------------------------------------------ preflight

    def check_compatibility(self, manifest: ModuleManifest) -> list[str]:
        """Return compatibility issues for the host platform/architecture."""
        issues: list[str] = []
        if manifest.platform.os != "macos":
            issues.append(f"unsupported OS {manifest.platform.os!r} (expected macos)")
        if _HOST_ARCH not in manifest.platform.architectures:
            issues.append(
                f"host architecture {_HOST_ARCH!r} not in {manifest.platform.architectures}"
            )
        return issues

    def check_dependencies(self, manifest: ModuleManifest) -> list[str]:
        """Return external tools declared in the manifest that are not installed."""
        missing = []
        for tool in manifest.dependencies:
            if shutil.which(tool) is None:
                missing.append(tool)
        return missing

    def missing_permissions(self, manifest: ModuleManifest) -> list[str]:
        """Declared *required* permissions currently unavailable."""
        return missing_permissions(
            manifest, self._permission_context.availability_snapshot()
        )

    def can_launch(self, module_id: str) -> tuple[bool, list[str]]:
        """Return ``(ok, issues)`` whether a module can be launched right now."""
        descriptor = self._modules.get(module_id)
        if descriptor is None:
            return (False, [f"unknown module {module_id!r}"])
        return (descriptor.healthy, descriptor.issues)

    # ------------------------------------------------------------------ registration / access

    def register(
        self,
        module_id: str,
        instance: Any,
        manifest: ModuleManifest,
    ) -> None:
        """Register a module instance directly (used by tests and the example module)."""
        descriptor = ModuleDescriptor(
            module_id=module_id,
            manifest=manifest,
            directory=Path(),
            instance=instance,
        )
        self._modules[module_id] = descriptor

    def get(self, module_id: str) -> ModuleDescriptor | None:
        return self._modules.get(module_id)

    def list(self) -> list[ModuleDescriptor]:
        return list(self._modules.values())

    # ------------------------------------------------------------------ instance loading

    def _load_instance(self, descriptor: ModuleDescriptor) -> Any:
        if descriptor.instance is not None:
            return descriptor.instance
        if descriptor.module_path is None:
            raise ValueError(
                f"module {descriptor.module_id} has no executable module.py"
            )
        spec = importlib.util.spec_from_file_location(
            descriptor.module_id, descriptor.module_path
        )
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load module from {descriptor.module_path}")
        module = importlib.util.module_from_spec(spec)

        # Make relative imports inside module.py (e.g. ``from .collector import ...``)
        # resolve by registering the module as part of the ``modules.<id>`` package.
        # The console script does not put REPO_ROOT on sys.path, so the package must
        # be registered manually with a __path__ that points at the module directory.
        package_name = f"modules.{descriptor.module_id}"
        pkg = sys.modules.get(package_name)
        if pkg is None:
            pkg = types.ModuleType(package_name)
            pkg.__path__ = [str(descriptor.directory)]
            pkg.__file__ = str(descriptor.directory / "__init__.py")
            sys.modules[package_name] = pkg
        module.__package__ = package_name

        spec.loader.exec_module(module)
        if hasattr(module, "create_module"):
            instance = module.create_module()
        elif hasattr(module, "MODULE"):
            instance = module.MODULE
        else:
            raise AttributeError(
                f"{descriptor.module_path} exposes no create_module() or MODULE"
            )
        descriptor.instance = instance
        return instance

    # ------------------------------------------------------------------ launch

    async def run(
        self,
        module_id: str,
        context: dict[str, Any],
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Launch a module and return a schema-validated :class:`ModuleResult`.

        Failure isolation: permission gaps, missing dependencies, module
        exceptions, timeouts, and bad results all become a FAILED/PARTIAL
        ModuleResult with the error recorded — never a crash.
        """
        options = options or {}
        context = dict(context)
        context.setdefault("module_id", module_id)
        descriptor = self._modules.get(module_id)
        if descriptor is None:
            return _unknown_module_result(
                module_id, context.get("module_version", "unknown")
            )

        started_at = context.get("started_at") or _utc_now()

        # Preflight: compatibility + dependencies + permissions.
        problems: list[str] = []
        problems.extend(descriptor.compatibility_issues)
        problems.extend(f"missing dependency: {d}" for d in descriptor.deps_missing)
        permissions_missing = self.missing_permissions(descriptor.manifest)
        descriptor.permissions_missing = permissions_missing
        problems.extend(f"missing permission: {p}" for p in permissions_missing)

        if (
            descriptor.load_error
            or not descriptor.compatible
            or descriptor.deps_missing
        ):
            return _failed_result(
                module_id,
                context.get("module_version", descriptor.manifest.version),
                started_at,
                "preflight failed: " + "; ".join(problems) or "preflight failed",
            )

        # Load the module instance (isolated from other modules).
        try:
            instance = self._load_instance(descriptor)
        except Exception as exc:
            return _failed_result(
                module_id,
                context.get("module_version", descriptor.manifest.version),
                started_at,
                f"failed to load module: {type(exc).__name__}: {exc}",
            )

        # Run via the execution engine (timeout, cancellation, concurrency).
        try:
            result = await self._engine.run_module(
                instance,
                context,
                options,
                timeout=descriptor.manifest.execution.timeout,
            )
        except Exception as exc:
            return _failed_result(
                module_id,
                context.get("module_version", descriptor.manifest.version),
                started_at,
                f"execution engine error: {type(exc).__name__}: {exc}",
            )

        # Add collection gaps for missing required permissions.
        if permissions_missing:
            for perm in permissions_missing:
                result.collection_gaps.append(
                    CollectionGap(
                        resource=perm,
                        reason=f"required permission {perm} not granted",
                        required_permission=perm,
                    )
                )
            if result.status == ModuleStatus.SUCCESS:
                result.status = ModuleStatus.PARTIAL

        # Validate the result schema.
        violations = self.validate_result(result)
        if violations:
            result.warnings.extend(f"schema violation: {v}" for v in violations)
            if result.status == ModuleStatus.SUCCESS:
                result.status = ModuleStatus.PARTIAL

        return result

    # ------------------------------------------------------------------ validation / health

    def validate_result(self, result: Any) -> list[str]:
        """Validate a ModuleResult against the frozen schema. Returns violation messages."""
        if not isinstance(result, ModuleResult):
            return [f"result is not a ModuleResult (got {type(result).__name__})"]
        violations: list[str] = []
        try:
            ModuleResult.model_validate(result.model_dump())
        except Exception as exc:
            violations.append(f"pydantic: {exc}")
        try:
            _validate_against_schema(
                result.model_dump(), SCHEMAS / "module_result.schema.json"
            )
        except Exception as exc:
            violations.append(f"schema: {exc}")
        return violations

    def health(self) -> dict[str, Any]:
        total = len(self._modules)
        healthy = sum(1 for d in self._modules.values() if d.healthy)
        return {
            "modules": total,
            "healthy": healthy,
            "unhealthy": total - healthy,
            "ids": sorted(self._modules),
        }


def _utc_now() -> str:
    from datetime import datetime

    return datetime.now(UTC).isoformat()


def _failed_result(module_id, module_version, started_at, error, collection_gaps=None):
    from core.contracts.enums import ModuleStatus

    return ModuleResult(
        module_id=module_id,
        module_version=module_version,
        started_at=started_at,
        completed_at=_utc_now(),
        status=ModuleStatus.FAILED,
        errors=[error],
        collection_gaps=list(collection_gaps or []),
    )


def _unknown_module_result(module_id, module_version):
    return _failed_result(
        module_id, module_version, _utc_now(), f"unknown module {module_id!r}"
    )


def _placeholder_manifest(module_id: str) -> ModuleManifest:
    from core.contracts.manifest_loader import Execution, Permissions, Platform

    return ModuleManifest(
        id=module_id,
        name=module_id,
        version="0.0.0",
        description="placeholder for manifest that failed to load",
        platform=Platform(os="macos", architectures=["arm64", "x86_64"]),
        execution=Execution(mode="snapshot", read_only=True, timeout=30),
        permissions=Permissions(root="unavailable", full_disk_access="unavailable"),
        dependencies=[],
        outputs=["observation"],
    )


# JSON Schema validation with a local ref store (no network access).
_SCHEMA_STORE: dict[str, Any] | None = None


def _schema_store() -> dict[str, Any]:
    global _SCHEMA_STORE
    if _SCHEMA_STORE is None:
        store: dict[str, Any] = {}
        for path in sorted(SCHEMAS.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            sid = data.get("$id")
            if sid:
                store[sid] = data
        _SCHEMA_STORE = store
    return _SCHEMA_STORE


def _validate_against_schema(instance: Any, schema_path: Path) -> None:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    store = _schema_store()
    resolver = jsonschema.RefResolver.from_schema(schema, store=store)
    validator_cls = jsonschema.validators.validator_for(schema)
    validator = validator_cls(schema, resolver=resolver)
    validator.validate(instance)
