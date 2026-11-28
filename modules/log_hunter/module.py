"""LogHunter module entry point implementing the SecurityModule protocol.

LogHunter performs a read-only snapshot of Unified Log entries: authentication,
login/logout, sudo, SSH, application execution, launchd, TCC, XProtect /
Gatekeeper, system extension, network, install, configuration and crash
events, with custom predicates and time-range filtering. It is *not*
continuous telemetry.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from core.contracts import (
    CollectionGap,
    ModuleResult,
    ModuleStatus,
)

from .collector import collect_logs
from .detections import _load_config, run_detections
from .normalizer import normalize_outcome, observation_to_model


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def create_module():
    return LogHunter()


class LogHunter:
    def describe(self) -> dict[str, Any]:
        return {
            "id": "log_hunter",
            "name": "LogHunter",
            "version": "1.0.0",
            "description": (
                "Investigates Unified Log security events: authentication, "
                "login/logout, sudo, SSH, application execution, launchd, "
                "TCC, XProtect/Gatekeeper, system extension, network, install, "
                "configuration and crash events, with custom predicates and "
                "time-range filtering."
            ),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        started_at = _utc_now()
        module_id = str(context.get("module_id", "log_hunter"))
        module_version = str(context.get("module_version", "1.0.0"))

        config = _load_config()
        if isinstance(options, dict):
            # Shallow merge: runtime options override config values.
            for key, value in options.items():
                if key == "detection" and isinstance(value, dict):
                    config.setdefault("detection", {}).update(value)
                else:
                    config[key] = value

        # Collection options.
        fixture_dir = options.get("fixture_dir") if isinstance(options, dict) else None
        start_time = options.get("start_time") if isinstance(options, dict) else None
        end_time = options.get("end_time") if isinstance(options, dict) else None
        process = options.get("process") if isinstance(options, dict) else None
        subsystem = options.get("subsystem") if isinstance(options, dict) else None
        event_types = options.get("event_types") if isinstance(options, dict) else None
        custom_predicate = (
            options.get("custom_predicate") if isinstance(options, dict) else None
        )
        limit = options.get("limit") if isinstance(options, dict) else None

        executor = options.get("executor") if isinstance(options, dict) else None
        from core.execution.subprocess_runner import run_command

        if executor is None:
            executor = run_command

        outcome = await collect_logs(
            executor=executor,
            fixture_dir=fixture_dir,
            start_time=start_time,
            end_time=end_time,
            process=process,
            subsystem=subsystem,
            event_types=event_types,
            custom_predicate=custom_predicate,
            limit=limit,
        )

        observations = normalize_outcome(outcome, module_id=module_id)
        detection_config = (
            config.get("detection", {}) if isinstance(config, dict) else {}
        )
        findings = run_detections(observations, config={"detection": detection_config})

        collection_gaps = [
            CollectionGap(
                resource=gap,
                reason="collection source unavailable or permission restricted",
                required_permission=None,
            )
            for gap in outcome.gaps
        ]
        errors = list(outcome.errors)
        status = (
            ModuleStatus.PARTIAL
            if (collection_gaps or errors)
            else ModuleStatus.SUCCESS
        )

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
            collection_gaps=collection_gaps,
            statistics={
                "log_records": len(outcome.records),
                "filtered_out": outcome.filtered_out,
                "observations": len(observations),
                "findings": len(findings),
                "collection_gaps": len(collection_gaps),
                "tools_used": outcome.tools_used,
            },
        )
