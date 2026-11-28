"""Tests for ExtensionHunter detections. Synthetic observations only."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
from extension_hunter.detections import run_detections

from core.contracts.enums import Confidence, Severity

_FINDING_SCHEMA = json.loads(
    Path("schemas/finding.schema.json").read_text(encoding="utf-8")
)


def _extension_observation(
    object_type, bundle_id, team_id, signed, is_apple, state="activated enabled"
) -> dict:
    return {
        "observation_id": "obs-ext",
        "module_id": "extension_hunter",
        "source": "systemextensionsctl",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": object_type,
        "object_identifier": bundle_id,
        "attributes": {
            "bundle_id": bundle_id,
            "team_id": team_id,
            "state": state,
            "type": object_type,
            "signed": signed,
            "is_apple": is_apple,
        },
        "evidence_reference": None,
    }


def test_unsigned_third_party_extension_produces_finding():
    findings = run_detections(
        [
            _extension_observation(
                "driver_extension", "cn.wch.CH34xVCPDriver", "5JZGQTGU4W", False, False
            )
        ],
        trusted_teams=[],
    )
    assert any(f.rule_id == "EXT-PY-001" for f in findings)
    f = next(f for f in findings if f.rule_id == "EXT-PY-001")
    assert f.severity == Severity.MEDIUM
    assert f.confidence == Confidence.MEDIUM
    assert f.module_id == "extension_hunter"


def test_apple_signed_extension_no_finding():
    findings = run_detections(
        [
            _extension_observation(
                "system_extension", "com.apple.Example", "TEAMAPPLE", True, True
            )
        ],
        trusted_teams=[],
    )
    assert findings == []


def test_signed_third_party_extension_no_finding():
    findings = run_detections(
        [
            _extension_observation(
                "driver_extension", "cn.wch.CH34xVCPDriver", "5JZGQTGU4W", True, False
            )
        ],
        trusted_teams=[],
    )
    assert findings == []


def test_third_party_kernel_extension_produces_info_finding():
    findings = run_detections(
        [
            _extension_observation(
                "kernel_extension",
                "com.example.thirdparty.kext",
                "ABCD1234",
                True,
                False,
            )
        ],
        trusted_teams=[],
    )
    assert any(f.rule_id == "EXT-PY-002" for f in findings)
    f = next(f for f in findings if f.rule_id == "EXT-PY-002")
    assert f.severity == Severity.INFO


def test_trusted_team_kernel_extension_no_finding():
    findings = run_detections(
        [
            _extension_observation(
                "kernel_extension", "com.example.known.kext", "TRUSTED1", True, False
            )
        ],
        trusted_teams=["TRUSTED1"],
    )
    assert findings == []


def test_unknown_signing_no_finding_incomplete_not_malicious():
    """signed=None must not match 'signed equals false' (gap, not malicious)."""
    findings = run_detections(
        [
            _extension_observation(
                "system_extension", "com.example.unknown", None, None, False
            )
        ],
        trusted_teams=[],
    )
    assert findings == []


def test_findings_validate_against_schema():
    findings = run_detections(
        [
            _extension_observation(
                "driver_extension", "cn.wch.CH34xVCPDriver", "5JZGQTGU4W", False, False
            )
        ],
        trusted_teams=[],
    )
    assert findings
    for f in findings:
        jsonschema.validate(f.model_dump(), _FINDING_SCHEMA)
