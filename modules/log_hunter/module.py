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

        # Collection options: config.yaml supplies defaults, runtime options
        # override them. Previously only `options` was read, so a plain
        # `macfk run log_hunter` ignored every configured collection bound and
        # ran an unbounded `log show` that stalled until timeout.
        runtime = options if isinstance(options, dict) else {}
        collection = dict(config.get("collection") or {})
        collection.update({k: v for k, v in runtime.items() if k in collection or k in {
            "last", "timeout", "fixture_dir", "start_time", "end_time", "process",
            "subsystem", "event_types", "custom_predicate", "limit", "executor",
            "debug",
        }})

        fixture_dir = collection.get("fixture_dir")
        start_time = collection.get("start_time")
        end_time = collection.get("end_time")
        last = collection.get("last")
        process = collection.get("process") or collection.get("process_filter")
        subsystem = collection.get("subsystem") or collection.get("subsystem_filter")
        event_types = collection.get("event_types")
        custom_predicate = collection.get("custom_predicate")
        limit = collection.get("limit")
        timeout = collection.get("timeout", 120.0)
        debug = bool(collection.get("debug", True))

        # `limit: 0` in config means "no cap"; pass None to keep it a no-op.
        if limit is not None and int(limit) <= 0:
            limit = None

        executor = runtime.get("executor")
        from core.execution.subprocess_runner import run_command

        if executor is None:
            executor = run_command

        outcome = await collect_logs(
            executor=executor,
            fixture_dir=fixture_dir,
            start_time=start_time,
            end_time=end_time,
            last=last,
            process=process,
            subsystem=subsystem,
            event_types=event_types,
            custom_predicate=custom_predicate,
            limit=limit,
            timeout=float(timeout),
            debug=debug,
        )

        observations = normalize_outcome(outcome, module_id=module_id)
        detection_config = (
            config.get("detection", {}) if isinstance(config, dict) else {}
        )
        findings = run_detections(observations, config={"detection": detection_config})

        # Keep the real failure detail in the gap so the report explains what
        # could not be collected. `required_permission` is optional and is
        # omitted (None) unless the cause was actually a permission problem.
        gap_reason = "; ".join(outcome.errors) or "collection source unavailable"
        collection_gaps = [
            CollectionGap(
                resource=gap,
                reason=gap_reason,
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
            warnings=list(outcome.warnings),
            errors=errors,
            collection_gaps=collection_gaps,
            statistics={
                "log_records": len(outcome.records),
                "raw_records": outcome.raw_record_count,
                "filtered_out": outcome.filtered_out,
                "observations": len(observations),
                "findings": len(findings),
                "collection_gaps": len(collection_gaps),
                "tools_used": outcome.tools_used,
                # Collection scope is reported explicitly: a 15-minute window
                # is a snapshot, never "every log on the host".
                "collection_window": outcome.window or "unbounded",
                "collection_level": outcome.level,
                "output_truncated": outcome.output_truncated,
                "collection_duration_seconds": round(outcome.duration_seconds, 2),
            },
        )
