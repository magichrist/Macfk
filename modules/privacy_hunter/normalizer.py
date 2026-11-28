"""Normalize raw PrivacyHunter collection into shared observations."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.contracts import Observation


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def normalize_outcome(outcome: Any) -> list[dict[str, Any]]:
    """Turn a :class:`CollectionOutcome` into observation dicts.

    Attributes are nested under ``attributes`` so the shared detection engine
    can resolve dotted fields such as ``attributes.granted``.
    """
    observations: list[dict[str, Any]] = []
    for entry in outcome.entries:
        app = outcome.apps.get(entry.bundle_id or "")
        attributes = {
            "purpose": entry.purpose,
            "bundle_id": entry.bundle_id,
            "client_type": entry.client_type,
            "granted": entry.granted,
            "auth_value": entry.auth_value,
            "last_modified": entry.last_modified,
            "app_path": app.path if app else None,
            "bundle_signed": app.signed if app else False,
            "team_id": app.team_id if app else None,
            "signing_identifier": app.signing_identifier if app else None,
            "is_apple": app.is_apple if app else False,
        }
        observations.append(
            {
                "observation_id": uuid4().hex,
                "module_id": "privacy_hunter",
                "source": f"tcc_db:{outcome.db_path or 'unknown'}",
                "timestamp": _utc_now(),
                "object_type": "tcc_permission",
                "object_identifier": f"{entry.bundle_id or 'unknown'}/{entry.purpose}",
                "attributes": attributes,
                "evidence_reference": outcome.db_path,
            }
        )
    return observations


def observation_to_model(observation: dict[str, Any]) -> Observation:
    return Observation(**observation)
