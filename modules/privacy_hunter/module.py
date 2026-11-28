"""PrivacyHunter module entry point implementing the SecurityModule protocol."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from core.contracts import (
    ModuleResult,
    ModuleStatus,
)

from .collector import collect_all
from .detections import run_detections
from .normalizer import normalize_outcome, observation_to_model


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def create_module():
    return PrivacyHunter()


class PrivacyHunter:
    def describe(self) -> dict[str, Any]:
        return {
            "id": "privacy_hunter",
            "name": "PrivacyHunter",
            "version": "1.0.0",
            "description": (
                "Audits Transparency, Consent, and Control (TCC) permissions "
                "granted to applications and services."
            ),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        started_at = _utc_now()
        module_id = str(context.get("module_id", "privacy_hunter"))
        module_version = str(context.get("module_version", "1.0.0"))

        from core.execution.subprocess_runner import run_command

        outcome = await collect_all(executor=run_command)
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
            observations=[observation_to_model(o) for o in observations],
            findings=findings,
            evidence=[],
            warnings=[],
            errors=errors,
            collection_gaps=gaps,
            statistics={
                "tcc_entries": len(observations),
                "apps_inspected": len(outcome.apps),
                "findings": len(findings),
                "collection_gaps": len(gaps),
            },
        )
