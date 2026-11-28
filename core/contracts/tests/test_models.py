"""Tests for shared data models and their schema round-trip."""

from pydantic import ValidationError

from core.contracts.enums import Confidence, IntegrityStatus, ModuleStatus, Severity
from core.contracts.models import (
    IOC,
    CollectionGap,
    Evidence,
    Finding,
    ModuleResult,
    Observation,
)

from ._schema_support import validator_for


def test_module_result_round_trip_validates_against_schema() -> None:
    result = ModuleResult(
        module_id="proc_hunter",
        module_version="1.0.0",
        started_at="2026-11-27T10:14:55Z",
        completed_at="2026-11-27T10:15:00Z",
        status=ModuleStatus.SUCCESS,
        observations=[
            Observation(
                observation_id="obs-1",
                module_id="proc_hunter",
                source="ps",
                timestamp="2026-11-27T10:14:56Z",
                object_type="process",
                object_identifier="4217",
                attributes={"pid": 4217},
            )
        ],
        findings=[
            Finding(
                finding_id="finding-1",
                rule_id="MAC-PROC-001",
                module_id="proc_hunter",
                title="Unsigned process",
                description="Unsigned executable running.",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                first_seen="2026-11-27T10:14:56Z",
            )
        ],
        collection_gaps=[
            CollectionGap(
                resource="/var/log/system.log",
                reason="Unavailable without root",
                required_permission="root",
            )
        ],
        statistics={"processes_enumerated": 142},
    )
    payload = result.model_dump(mode="json")
    validator = validator_for("module_result.schema.json")
    errors = list(validator.iter_errors(payload))
    assert not errors, [error.message for error in errors]


def test_unknown_status_is_rejected() -> None:
    try:
        ModuleResult(
            module_id="proc_hunter",
            module_version="1.0.0",
            started_at="2026-11-27T10:14:55Z",
            completed_at="2026-11-27T10:15:00Z",
            status="COMPLETED",  # type: ignore[arg-type]
        )
    except ValidationError:
        pass
    else:
        raise AssertionError("ModuleResult accepted an unknown status")


def test_confidence_float_is_rejected() -> None:
    try:
        Finding(
            finding_id="finding-1",
            rule_id="MAC-PROC-001",
            module_id="proc_hunter",
            title="x",
            description="x",
            severity=Severity.LOW,
            confidence=0.85,  # type: ignore[arg-type]
            first_seen="2026-11-27T10:14:56Z",
        )
    except ValidationError:
        pass
    else:
        raise AssertionError("Finding accepted a numeric confidence")


def test_evidence_sha256_format() -> None:
    ev = Evidence(
        evidence_id="ev-1",
        source="localhost",
        original_path="/tmp/a",
        collected_path="/case/ev/a",
        sha256="a" * 64,
        size=0,
        collected_at="2026-11-27T10:15:00Z",
        collection_method="copy",
        tool_version="0.1.0",
    )
    assert ev.integrity_status is IntegrityStatus.UNVERIFIED


def test_ioc_serializes() -> None:
    ioc = IOC(
        ioc_id="ioc-1",
        indicator_type="sha256",
        indicator_value="a" * 64,
        source="local",
        confidence=Confidence.HIGH,
        first_seen="2026-11-27T10:15:00Z",
    )
    assert ioc.model_dump()["tags"] == []
