"""ProcHunter module entry point implementing the SecurityModule protocol.

Implements First.md Module 02: read-only process enumeration and suspicious
process investigation. Public entry points expected by the Module Manager:
- :func:`create_module` (preferred) or module-level :data:`MODULE`.
"""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

from core.contracts import (
    CollectionGap,
    Evidence,
    ModuleResult,
    ModuleStatus,
)
from core.contracts.enums import IntegrityStatus

from .collector import collect
from .detections import ProcDetections
from .models import ProcessOutcome
from .normalizer import MODULE_ID, normalize_outcome

MODULE_VERSION = "1.0.0"

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = Path(__file__).with_name("config.yaml")


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _load_config() -> dict[str, Any]:
    import yaml

    defaults = {
        "collection": {
            "sources": ["ps"],
            "timeout_seconds": 30,
        },
        "detection": {"enabled": True},
    }
    if not CONFIG_PATH.is_file():
        return defaults
    try:
        data = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
    except Exception:
        return defaults
    if not isinstance(data, dict):
        return defaults
    merged: dict[str, Any] = {}
    for key in ("collection", "detection"):
        merged[key] = dict(defaults.get(key, {}))
        if isinstance(data.get(key), dict):
            merged[key].update(data[key])
    return merged


class ProcHunter:
    """Read-only process investigator."""

    def __init__(self) -> None:
        self.module_id = MODULE_ID
        self.module_version = MODULE_VERSION

    # ------------------------------------------------------------------ protocol

    def describe(self) -> dict[str, Any]:
        """Return static module metadata (First.md §5.3)."""
        return {
            "id": self.module_id,
            "name": "ProcHunter",
            "version": self.module_version,
            "description": (
                "Read-only process enumeration and suspicious process "
                "investigation: PID/PPID, process tree, executable paths, "
                "command line, user and group, privileges, start time, CPU/"
                "memory, code signing, Team ID, and notarization."
            ),
            "platform": {"os": "macos", "architectures": ["arm64", "x86_64"]},
            "execution": {"mode": "snapshot", "read_only": True, "timeout": 180},
            "permissions": {
                "root": "optional",
                "full_disk_access": "optional",
                "notes": (
                    "Root and Full Disk Access are optional. Without them, "
                    "protected process metadata is reported as collection "
                    "gaps and the module reports PARTIAL instead of failing."
                ),
            },
            "dependencies": [],
            "outputs": ["observation", "finding", "evidence_reference"],
            "read_only": True,
            "rules_dir": str(REPO_ROOT / "rules" / "process"),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any] | None = None
    ) -> ModuleResult:
        """Execute ProcHunter and return a schema-valid ModuleResult."""
        options = options or {}
        context = dict(context)
        context.setdefault("module_id", self.module_id)
        context.setdefault("module_version", self.module_version)
        started_at = context.get("started_at") or _utc_now()

        config = _load_config()
        collect_options: dict[str, Any] = dict(config.get("collection", {}))
        collect_options["fixture_dir"] = options.get("fixture_dir")

        detection_enabled = bool(
            (options.get("detection") or config.get("detection", {})).get(
                "enabled", True
            )
        )

        gaps: list[CollectionGap] = []
        errors: list[str] = []
        warnings: list[str] = []

        # ------------------------------------------------------------------ collect
        try:
            outcome: ProcessOutcome = await collect(context, collect_options)
        except Exception as exc:
            errors.append(f"collection failed: {type(exc).__name__}: {exc}")
            outcome = ProcessOutcome()

        gaps.extend(
            CollectionGap(
                resource=gap.get("resource", "unknown"),
                reason=gap.get("reason", "collection unavailable"),
                required_permission=gap.get("required_permission"),
            )
            for gap in outcome.gaps
        )
        errors.extend(outcome.errors)

        # ------------------------------------------------------------------ normalize
        observations, collected_evidence = normalize_outcome(
            outcome, self.module_id, self.module_version
        )

        # ------------------------------------------------------------------ detect
        findings: list = []
        if detection_enabled:
            try:
                detections = ProcDetections()
                if not detections.available:
                    warnings.append(
                        f"process detection rules unavailable: {detections.load_error or 'unknown error'}"
                    )
                else:
                    findings = detections.evaluate_many(observations)
                    warnings.extend(
                        f"rejected rule {path}: {message}"
                        for path, message in detections.rejected_rules
                    )
            except Exception as exc:
                errors.append(f"detection failed: {type(exc).__name__}: {exc}")

        # ------------------------------------------------------------------ evidence (hash references only)
        evidence: list[Evidence] = list(collected_evidence)
        now = _utc_now()
        for proc in outcome.processes:
            if not proc.path:
                continue
            try:
                digest = sha256(Path(proc.path).read_bytes()).hexdigest()
                evidence.append(
                    Evidence(
                        evidence_id=f"ev:{digest[:16]}",
                        source=self.module_id,
                        original_path=proc.path,
                        collected_path=proc.path,
                        sha256=digest,
                        size=Path(proc.path).stat().st_size,
                        collected_at=now,
                        collection_method="hash_reference",
                        tool_version=self.module_version,
                        metadata={"source_type": "executable", "pid": proc.pid},
                        integrity_status=IntegrityStatus.UNVERIFIED,
                    )
                )
            except OSError:
                continue

        # ------------------------------------------------------------------ assemble result
        warnings.extend(errors)
        status = ModuleStatus.PARTIAL if gaps or errors else ModuleStatus.SUCCESS

        return ModuleResult(
            module_id=self.module_id,
            module_version=self.module_version,
            started_at=started_at,
            completed_at=_utc_now(),
            status=status,
            observations=list(observations),
            findings=list(findings),
            evidence=evidence,
            warnings=warnings,
            errors=errors,
            collection_gaps=list(gaps),
            statistics={
                "processes": len(outcome.processes),
                "executables": len(outcome.executables),
                "observations": len(observations),
                "findings": len(findings),
                "collection_gaps": len(gaps),
            },
        )


def create_module() -> ProcHunter:
    """Factory used by the Module Manager to instantiate this module."""
    return ProcHunter()


MODULE = ProcHunter()
