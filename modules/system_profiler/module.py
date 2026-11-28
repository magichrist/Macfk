"""SystemProfiler module entry point implementing the SecurityModule protocol."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from core.contracts import (
    ModuleResult,
    ModuleStatus,
    Observation,
)

from .collector import DEFAULT_POSTURE_CHECKS, collect_all
from .detections import run_detections
from .models import SystemProfileOutcome
from .normalizer import normalize_outcome


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _load_config(config_path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def create_module():
    return SystemProfiler()


class SystemProfiler:
    def describe(self) -> dict[str, Any]:
        return {
            "id": "system_profiler",
            "name": "SystemProfiler",
            "version": "1.0.0",
            "description": (
                "Collects system inventory (hardware, OS, architecture, "
                "storage, applications, packages, users, services, extensions) "
                "and a security posture snapshot."
            ),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        started_at = _utc_now()
        module_id = str(context.get("module_id", "system_profiler"))
        module_version = str(context.get("module_version", "1.0.0"))
        options = dict(options or {})

        from core.execution.subprocess_runner import run_command

        config_path = Path(__file__).resolve().parent / "config.yaml"
        config = _load_config(config_path)

        sections = options.get("sections") or config.get("sections") or {}
        posture_checks = options.get("posture_checks") or config.get(
            "posture_checks", DEFAULT_POSTURE_CHECKS
        )

        outcome: SystemProfileOutcome = await collect_all(
            executor=run_command,
            sections=sections,
            posture_checks=posture_checks,
        )
        observations = normalize_outcome(outcome)
        findings = run_detections(observations)

        gaps = list(outcome.gaps)
        errors = list(outcome.errors)
        status = ModuleStatus.PARTIAL if gaps or errors else ModuleStatus.SUCCESS

        return ModuleResult(
            module_id=module_id,
            module_version=module_version,
            started_at=started_at,
            completed_at=_utc_now(),
            status=status,
            observations=[Observation(**o) for o in observations],
            findings=findings,
            evidence=[],
            warnings=[],
            errors=errors,
            collection_gaps=gaps,
            statistics={
                "observations": len(observations),
                "findings": len(findings),
                "applications": len(outcome.applications),
                "packages": len(outcome.packages),
                "services": len(outcome.services),
                "extensions": len(outcome.system_extensions)
                + len(outcome.kernel_extensions),
                "posture_checks": len(outcome.posture_checks),
                "collection_gaps": len(gaps),
                "architecture": outcome.architecture.machine_arch,
            },
        )
