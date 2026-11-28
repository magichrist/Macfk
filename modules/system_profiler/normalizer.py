"""Normalize SystemProfiler collection into shared observations."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.contracts import Observation

from .models import SystemProfileOutcome


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _observation(
    *,
    source: str,
    object_type: str,
    object_identifier: str,
    attributes: dict[str, Any],
    evidence_reference: str | None = None,
) -> dict[str, Any]:
    return {
        "observation_id": uuid4().hex,
        "module_id": "system_profiler",
        "source": source,
        "timestamp": _utc_now(),
        "object_type": object_type,
        "object_identifier": object_identifier,
        "attributes": attributes,
        "evidence_reference": evidence_reference,
    }


def normalize_outcome(outcome: SystemProfileOutcome) -> list[dict[str, Any]]:
    """Turn a :class:`SystemProfileOutcome` into observation dicts.

    Attributes live under ``attributes`` so the shared detection engine can
    resolve dotted fields such as ``attributes.enabled``.
    """
    observations: list[dict[str, Any]] = []

    observations.append(
        _observation(
            source="sw_vers",
            object_type="system_os",
            object_identifier="system:os",
            attributes={
                "product_name": outcome.os.product_name,
                "product_version": outcome.os.product_version,
                "build_version": outcome.os.build_version,
                "kernel_release": outcome.os.kernel_release,
            },
        )
    )

    observations.append(
        _observation(
            source="uname",
            object_type="system_architecture",
            object_identifier="system:architecture",
            attributes={
                "machine_arch": outcome.architecture.machine_arch,
                "rosetta_active": outcome.architecture.rosetta_active,
            },
            evidence_reference="sysctl.proc_translated",
        )
    )

    observations.append(
        _observation(
            source="sysctl",
            object_type="system_hardware",
            object_identifier="system:hardware",
            attributes={
                "chip": outcome.hardware.chip,
                "physical_cpus": outcome.hardware.physical_cpus,
                "logical_cpus": outcome.hardware.logical_cpus,
                "memory_bytes": outcome.hardware.memory_bytes,
            },
        )
    )

    observations.append(
        _observation(
            source="df",
            object_type="system_storage",
            object_identifier="system:storage:/",
            attributes={
                "device": outcome.storage.device,
                "total_bytes": outcome.storage.total_bytes,
                "available_bytes": outcome.storage.available_bytes,
            },
        )
    )

    for display in outcome.displays:
        observations.append(
            _observation(
                source="system_profiler",
                object_type="display",
                object_identifier=f"display:{display.name or 'unknown'}",
                attributes={
                    "name": display.name,
                    "display_type": display.display_type,
                    "resolution": display.resolution,
                    "chipset_model": display.chipset_model,
                },
            )
        )

    for app in outcome.applications:
        observations.append(
            _observation(
                source="application_bundle",
                object_type="application",
                object_identifier=app.bundle_id or app.path or "unknown",
                attributes={
                    "bundle_id": app.bundle_id,
                    "name": app.name,
                    "version": app.version,
                    "path": app.path,
                },
                evidence_reference=app.path,
            )
        )

    for package in outcome.packages:
        observations.append(
            _observation(
                source="pkgutil",
                object_type="package",
                object_identifier=package,
                attributes={"package_id": package},
            )
        )

    observations.append(
        _observation(
            source="dscl",
            object_type="users_groups",
            object_identifier="system:users_groups",
            attributes={
                "users": outcome.users_groups.users,
                "groups": outcome.users_groups.groups,
                "administrators": outcome.users_groups.administrators,
            },
        )
    )

    for service in outcome.services:
        observations.append(
            _observation(
                source="launchctl",
                object_type="launchd_service",
                object_identifier=service.label or "unknown",
                attributes={
                    "label": service.label,
                    "pid": service.pid,
                    "status": service.status,
                },
            )
        )

    for ext in outcome.system_extensions:
        observations.append(
            _observation(
                source="systemextensionsctl",
                object_type="system_extension",
                object_identifier=ext.bundle_id or "unknown",
                attributes={
                    "bundle_id": ext.bundle_id,
                    "team_id": ext.team_id,
                    "version": ext.version,
                    "state": ext.state,
                    "type": ext.type,
                },
            )
        )

    for ext in outcome.kernel_extensions:
        observations.append(
            _observation(
                source="kextstat",
                object_type="kernel_extension",
                object_identifier=ext.bundle_id or "unknown",
                attributes={
                    "bundle_id": ext.bundle_id,
                    "team_id": ext.team_id,
                    "version": ext.version,
                    "state": ext.state,
                    "type": ext.type,
                },
            )
        )

    if outcome.mdm is not None:
        observations.append(
            _observation(
                source="profiles",
                object_type="mdm_enrollment",
                object_identifier="system:mdm",
                attributes={
                    "enrolled": outcome.mdm.get("enrolled"),
                    "status": outcome.mdm.get("status", "unknown"),
                    "detail": outcome.mdm.get("detail", ""),
                },
            )
        )

    if outcome.configuration_profiles is not None:
        observations.append(
            _observation(
                source="profiles",
                object_type="configuration_profiles",
                object_identifier="system:configuration_profiles",
                attributes={
                    "count": outcome.configuration_profiles,
                    "detail": f"{outcome.configuration_profiles} profile(s) installed",
                },
            )
        )

    for check in outcome.posture_checks:
        observations.append(
            _observation(
                source=check.source or f"system_profiler:posture:{check.check}",
                object_type="posture_check",
                object_identifier=f"system_profiler:posture:{check.check}",
                attributes={
                    "check": check.check,
                    "enabled": check.enabled,
                    "status": check.status,
                    "detail": check.detail,
                    "exit_code": check.exit_code,
                    "timed_out": check.timed_out,
                    "error": check.error,
                },
                evidence_reference=check.source or None,
            )
        )

    if outcome.security_software:
        observations.append(
            _observation(
                source="application_bundle",
                object_type="security_software",
                object_identifier="system:security_software",
                attributes={
                    "apps": [
                        {
                            "bundle_id": app.bundle_id,
                            "name": app.name,
                            "version": app.version,
                            "path": app.path,
                        }
                        for app in outcome.security_software
                    ]
                },
            )
        )

    return observations


def observation_to_model(observation: dict[str, Any]) -> Observation:
    return Observation(**observation)
