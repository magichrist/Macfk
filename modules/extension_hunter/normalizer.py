"""Normalize ExtensionHunter collection into shared observations."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.contracts import Observation

from .models import ExtensionOutcome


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
        "module_id": "extension_hunter",
        "source": source,
        "timestamp": _utc_now(),
        "object_type": object_type,
        "object_identifier": object_identifier,
        "attributes": attributes,
        "evidence_reference": evidence_reference,
    }


def normalize_outcome(outcome: ExtensionOutcome) -> list[dict[str, Any]]:
    """Turn an :class:`ExtensionOutcome` into observation dicts."""
    observations: list[dict[str, Any]] = []

    for ext in outcome.system_extensions:
        attributes = {
            "bundle_id": ext.bundle_id,
            "team_id": ext.team_id,
            "version": ext.version,
            "state": ext.state,
            "type": ext.type,
            "signed": ext.signed,
            "ad_hoc": ext.ad_hoc,
            "authorities": ext.authorities,
            "is_apple": ext.is_apple,
            "executable_path": ext.executable_path,
            "detail": ext.detail,
        }
        observations.append(
            _observation(
                source="systemextensionsctl",
                object_type=f"{ext.type or 'system_extension'}",
                object_identifier=ext.bundle_id or "unknown",
                attributes=attributes,
                evidence_reference=ext.executable_path,
            )
        )

    for ext in outcome.kernel_extensions:
        attributes = {
            "bundle_id": ext.bundle_id,
            "team_id": ext.team_id,
            "version": ext.version,
            "state": ext.state,
            "type": ext.type,
            "signed": ext.signed,
            "executable_path": ext.executable_path,
            "detail": ext.detail,
        }
        observations.append(
            _observation(
                source="kextstat",
                object_type="kernel_extension",
                object_identifier=ext.bundle_id or "unknown",
                attributes=attributes,
            )
        )

    return observations


def observation_to_model(observation: dict[str, Any]) -> Observation:
    return Observation(**observation)
