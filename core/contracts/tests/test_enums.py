"""Tests for shared enums (Severity, Confidence, ModuleStatus, IntegrityStatus)."""

from core.contracts.enums import (
    Confidence,
    IntegrityStatus,
    ModuleStatus,
    Severity,
)


def test_severity_values() -> None:
    assert {m.value for m in Severity} == {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert Severity("HIGH") is Severity.HIGH


def test_severity_rejects_arbitrary_values() -> None:
    try:
        Severity("bogus")
    except ValueError:
        pass
    else:
        raise AssertionError("Severity accepted an arbitrary value")


def test_confidence_values() -> None:
    assert {m.value for m in Confidence} == {"LOW", "MEDIUM", "HIGH"}
    assert Confidence("MEDIUM") is Confidence.MEDIUM


def test_confidence_is_not_a_float() -> None:
    try:
        Confidence(0.85)
    except ValueError:
        pass
    else:
        raise AssertionError("Confidence accepted a numeric probability-like value")


def test_module_statuses() -> None:
    assert {m.value for m in ModuleStatus} == {
        "SUCCESS",
        "PARTIAL",
        "FAILED",
        "SKIPPED",
        "UNSUPPORTED",
    }


def test_integrity_statuses() -> None:
    assert {m.value for m in IntegrityStatus} == {
        "verified",
        "missing",
        "tampered",
        "unverified",
    }
