"""Tests for HardeningAudit detection rules. Synthetic observations only."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
from hardening_audit.detections import run_detections

from core.contracts.enums import Confidence, Severity

_FINDING_SCHEMA = json.loads(
    Path("schemas/finding.schema.json").read_text(encoding="utf-8")
)


def _obs(check: str, enabled: bool | None, observation_id="obs-1") -> dict:
    status = "unknown" if enabled is None else ("enabled" if enabled else "disabled")
    return {
        "observation_id": observation_id,
        "module_id": "hardening_audit",
        "source": f"hardening:{check}",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "hardening_check",
        "object_identifier": f"hardening:{check}",
        "attributes": {"check": check, "enabled": enabled, "status": status},
        "evidence_reference": None,
    }


def test_sip_disabled_produces_finding():
    findings = run_detections([_obs("sip", False)])
    assert any(f.rule_id == "HARD-001" for f in findings)
    f = next(f for f in findings if f.rule_id == "HARD-001")
    assert f.severity == Severity.HIGH
    assert f.confidence == Confidence.HIGH


def test_filevault_off_produces_finding():
    findings = run_detections([_obs("filevault", False)])
    assert any(f.rule_id == "HARD-002" for f in findings)


def test_gatekeeper_disabled_produces_finding():
    findings = run_detections([_obs("gatekeeper", False)])
    assert any(f.rule_id == "HARD-003" for f in findings)


def test_firewall_disabled_produces_finding():
    findings = run_detections([_obs("firewall", False)])
    assert any(f.rule_id == "HARD-004" for f in findings)


def test_remote_login_enabled_produces_finding():
    findings = run_detections([_obs("remote_login", True)])
    assert any(f.rule_id == "HARD-005" for f in findings)


def test_guest_account_enabled_produces_finding():
    findings = run_detections([_obs("guest_account", True)])
    assert any(f.rule_id == "HARD-006" for f in findings)


def test_automatic_updates_disabled_produces_finding():
    findings = run_detections([_obs("automatic_updates", False)])
    assert any(f.rule_id == "HARD-007" for f in findings)


def test_secure_boot_disabled_produces_finding():
    findings = run_detections([_obs("secure_boot", False)])
    assert any(f.rule_id == "HARD-008" for f in findings)


def test_enabled_check_no_finding():
    findings = run_detections([_obs("sip", True), _obs("filevault", True)])
    assert findings == []


def test_unknown_check_produces_no_finding_incomplete_not_secure():
    """enabled=None must never match 'enabled equals false' (gap, not secure)."""
    findings = run_detections([_obs("sip", None)])
    assert findings == []


def test_findings_validate_against_schema():
    findings = run_detections([_obs("sip", False)])
    assert findings
    for f in findings:
        jsonschema.validate(f.model_dump(), _FINDING_SCHEMA)
