"""HardeningAudit module entry point implementing the SecurityModule protocol."""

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

from .collector import collect_all, resolve_checks
from .detections import run_detections
from .models import HardeningOutcome
from .normalizer import normalize_outcome


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _load_profile_flag(config_path: Path, profile_name: str, flag: str) -> bool:
    try:
        data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return False
    profiles = data.get("profiles") or {}
    return bool((profiles.get(profile_name) or {}).get(flag, False))


def create_module():
    return HardeningAudit()


class HardeningAudit:
    def describe(self) -> dict[str, Any]:
        return {
            "id": "hardening_audit",
            "name": "HardeningAudit",
            "version": "1.0.0",
            "description": (
                "Evaluates macOS security configuration against a configurable "
                "compliance-style profile."
            ),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        started_at = _utc_now()
        module_id = str(context.get("module_id", "hardening_audit"))
        module_version = str(context.get("module_version", "1.0.0"))
        options = dict(options or {})

        from core.execution.subprocess_runner import run_command

        config_path = Path(__file__).resolve().parent / "config.yaml"
        profile = str(options.get("profile", "default"))
        checks = resolve_checks(config_path, profile)
        include_mdm = bool(
            options.get("include_mdm")
            if "include_mdm" in options
            else _load_profile_flag(config_path, profile, "mdm")
        )
        include_profiles = bool(
            options.get("include_profiles")
            if "include_profiles" in options
            else _load_profile_flag(config_path, profile, "configuration_profiles")
        )

        outcome: HardeningOutcome = await collect_all(
            executor=run_command,
            checks=checks,
            include_mdm=include_mdm,
            include_profiles=include_profiles,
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
                "checks": len(outcome.checks),
                "findings": len(findings),
                "collection_gaps": len(gaps),
                "profile": profile,
            },
        )
