"""ExtensionHunter module entry point implementing the SecurityModule protocol."""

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

from .collector import collect_all
from .detections import run_detections
from .models import ExtensionOutcome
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
    return ExtensionHunter()


class ExtensionHunter:
    def describe(self) -> dict[str, Any]:
        return {
            "id": "extension_hunter",
            "name": "ExtensionHunter",
            "version": "1.0.0",
            "description": (
                "Inventories system and kernel extensions with publisher, "
                "Team ID, signing, and activation status."
            ),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        started_at = _utc_now()
        module_id = str(context.get("module_id", "extension_hunter"))
        module_version = str(context.get("module_version", "1.0.0"))
        options = dict(options or {})

        from core.execution.subprocess_runner import run_command

        config_path = Path(__file__).resolve().parent / "config.yaml"
        config = _load_config(config_path)

        sections = options.get("sections") or config.get("sections") or {}
        trusted_teams = options.get("trusted_teams") or config.get("trusted_teams", [])
        inspect_signing = options.get(
            "inspect_signing", config.get("inspect_signing", True)
        )

        outcome: ExtensionOutcome = await collect_all(
            executor=run_command,
            sections=sections,
            trusted_teams=trusted_teams,
            inspect_signing=inspect_signing,
        )
        observations = normalize_outcome(outcome)
        findings = run_detections(observations, trusted_teams=list(trusted_teams))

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
                "system_extensions": len(outcome.system_extensions),
                "kernel_extensions": len(outcome.kernel_extensions),
                "findings": len(findings),
                "collection_gaps": len(gaps),
            },
        )
