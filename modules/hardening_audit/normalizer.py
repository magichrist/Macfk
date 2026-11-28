"""Normalize HardeningAudit collection into shared observations."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from .models import HardeningOutcome


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def normalize_outcome(outcome: HardeningOutcome) -> list[dict[str, Any]]:
    observations: list[dict[str, Any]] = []
    for check in outcome.checks:
        attributes = {
            "check": check.check,
            "enabled": check.enabled,
            "status": check.status,
            "source": check.source,
            "detail": check.detail,
            "exit_code": check.exit_code,
            "timed_out": check.timed_out,
            "error": check.error,
        }
        observations.append(
            {
                "observation_id": uuid4().hex,
                "module_id": "hardening_audit",
                "source": f"hardening:{check.check}",
                "timestamp": _utc_now(),
                "object_type": "hardening_check",
                "object_identifier": f"hardening:{check.check}",
                "attributes": attributes,
                "evidence_reference": None,
            }
        )
    if outcome.mdm is not None:
        attributes = {
            "check": "mdm_enrollment",
            "enabled": outcome.mdm.get("enrolled"),
            "status": outcome.mdm.get("status", "unknown"),
            "source": "/usr/bin/profiles",
            "detail": outcome.mdm.get("detail", ""),
        }
        observations.append(
            {
                "observation_id": uuid4().hex,
                "module_id": "hardening_audit",
                "source": "hardening:mdm_enrollment",
                "timestamp": _utc_now(),
                "object_type": "hardening_check",
                "object_identifier": "hardening:mdm_enrollment",
                "attributes": attributes,
                "evidence_reference": None,
            }
        )
    if outcome.configuration_profiles is not None:
        attributes = {
            "check": "configuration_profiles",
            "enabled": None,
            "status": "observed",
            "source": "/usr/bin/profiles",
            "detail": f"{outcome.configuration_profiles} profile(s) installed",
        }
        observations.append(
            {
                "observation_id": uuid4().hex,
                "module_id": "hardening_audit",
                "source": "hardening:configuration_profiles",
                "timestamp": _utc_now(),
                "object_type": "hardening_check",
                "object_identifier": "hardening:configuration_profiles",
                "attributes": attributes,
                "evidence_reference": None,
            }
        )
    return observations
