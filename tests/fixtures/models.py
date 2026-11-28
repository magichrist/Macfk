"""Synthetic builders for the shared contract models (core.contracts.models).

All produced instances are fully valid against their Pydantic models and use
only synthetic, fixed values. Override any field via keyword arguments.
"""

from __future__ import annotations

from core.contracts import (
    IOC,
    CollectionGap,
    Evidence,
    Finding,
    ModuleResult,
    Observation,
)
from core.contracts.enums import Confidence, IntegrityStatus, ModuleStatus, Severity

_FIXED_NOW = "2026-11-27T10:14:55Z"


def _now() -> str:
    return _FIXED_NOW


def make_observation(**overrides) -> Observation:
    """Build a synthetic :class:`Observation`."""
    data = {
        "observation_id": "obs:synthetic-0001",
        "module_id": "proc_hunter",
        "source": "ps",
        "timestamp": _now(),
        "object_type": "process",
        "object_identifier": "4217",
        "attributes": {"pid": 4217, "name": "synthetic"},
        "evidence_reference": None,
    }
    data.update(overrides)
    return Observation(**data)


def make_finding(**overrides) -> Finding:
    """Build a synthetic :class:`Finding`."""
    data = {
        "finding_id": "finding:synthetic-0001",
        "rule_id": "MAC-PROC-001",
        "module_id": "proc_hunter",
        "title": "Synthetic finding",
        "description": "A fixture-only finding for harness tests.",
        "severity": Severity.MEDIUM,
        "confidence": Confidence.HIGH,
        "status": "new",
        "first_seen": _now(),
        "last_seen": None,
        "related_observations": ["obs:synthetic-0001"],
        "evidence_references": [],
        "explanation": "Synthetic explanation.",
        "recommended_actions": [],
        "references": [],
    }
    data.update(overrides)
    return Finding(**data)


def make_evidence(**overrides) -> Evidence:
    """Build a synthetic :class:`Evidence` (hash reference, never file content)."""
    import hashlib

    digest = hashlib.sha256(b"synthetic-evidence").hexdigest()
    data = {
        "evidence_id": f"ev:{digest[:16]}",
        "source": "proc_hunter",
        "original_path": "/tmp/synthetic/executable",
        "collected_path": "/tmp/synthetic/executable",
        "sha256": digest,
        "size": 1234,
        "collected_at": _now(),
        "collection_method": "hash_reference",
        "tool_version": "1.0.0",
        "metadata": {"source_type": "executable", "pid": 4217},
        "integrity_status": IntegrityStatus.UNVERIFIED,
    }
    data.update(overrides)
    return Evidence(**data)


def make_collection_gap(**overrides) -> CollectionGap:
    """Build a synthetic :class:`CollectionGap` for an uninspectable resource."""
    data = {
        "resource": "/var/log/system.log",
        "reason": "Unavailable without root",
        "required_permission": "root",
    }
    data.update(overrides)
    return CollectionGap(**data)


def make_ioc(**overrides) -> IOC:
    """Build a synthetic :class:`IOC` (hash-only, no live lookup)."""
    import hashlib

    digest = hashlib.sha256(b"synthetic-ioc").hexdigest()
    data = {
        "ioc_id": "ioc:synthetic-0001",
        "indicator_type": "sha256",
        "indicator_value": digest,
        "source": "synthetic",
        "confidence": Confidence.MEDIUM,
        "first_seen": _now(),
        "last_seen": None,
        "expiration": None,
        "tags": ["synthetic"],
    }
    data.update(overrides)
    return IOC(**data)


def make_module_result(**overrides) -> ModuleResult:
    """Build a synthetic :class:`ModuleResult` defaulting to SUCCESS."""
    data = {
        "module_id": "synthetic_mod",
        "module_version": "1.0.0",
        "started_at": _now(),
        "completed_at": _now(),
        "status": ModuleStatus.SUCCESS,
        "observations": [],
        "findings": [],
        "evidence": [],
        "warnings": [],
        "errors": [],
        "collection_gaps": [],
        "statistics": {"synthetic": True},
    }
    data.update(overrides)
    return ModuleResult(**data)
