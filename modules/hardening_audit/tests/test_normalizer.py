"""Tests for HardeningAudit normalization."""

from __future__ import annotations

from hardening_audit.models import CheckResult, HardeningOutcome
from hardening_audit.normalizer import normalize_outcome


def test_normalize_check_to_observation():
    outcome = HardeningOutcome(
        checks=[
            CheckResult(
                check="sip",
                enabled=False,
                status="disabled",
                source="/usr/bin/csrutil",
                detail="System Integrity Protection status: disabled.",
            )
        ]
    )
    observations = normalize_outcome(outcome)
    assert len(observations) == 1
    obs = observations[0]
    assert obs["object_type"] == "hardening_check"
    assert obs["module_id"] == "hardening_audit"
    attributes = obs["attributes"]
    assert attributes["check"] == "sip"
    assert attributes["enabled"] is False
    assert attributes["status"] == "disabled"


def test_normalize_unknown_check_produces_no_finding_basis():
    """A check that could not run has enabled=None; rules must not match it."""
    outcome = HardeningOutcome(
        checks=[
            CheckResult(
                check="filevault",
                enabled=None,
                status="unknown",
                error="fdesetup missing",
            )
        ]
    )
    observations = normalize_outcome(outcome)
    assert observations[0]["attributes"]["enabled"] is None


def test_normalize_mdm_and_profiles():
    outcome = HardeningOutcome(
        checks=[],
        mdm={
            "enrolled": True,
            "status": "enrolled",
            "detail": "MDM enrollment: Enrolled",
        },
        configuration_profiles=3,
    )
    observations = normalize_outcome(outcome)
    assert len(observations) == 2
    assert observations[0]["attributes"]["check"] == "mdm_enrollment"
    assert observations[1]["attributes"]["check"] == "configuration_profiles"
    assert observations[1]["attributes"]["detail"] == "3 profile(s) installed"
