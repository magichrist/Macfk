"""Tests for SystemProfiler detection rules. Synthetic observations only."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
from system_profiler.detections import run_detections

from core.contracts.enums import Confidence, Severity

_FINDING_SCHEMA = json.loads(
    Path("schemas/finding.schema.json").read_text(encoding="utf-8")
)


def _architecture_observation(machine_arch, rosetta_active) -> dict:
    return {
        "observation_id": "obs-arch",
        "module_id": "system_profiler",
        "source": "uname",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "system_architecture",
        "object_identifier": "system:architecture",
        "attributes": {"machine_arch": machine_arch, "rosetta_active": rosetta_active},
        "evidence_reference": None,
    }


def test_rosetta_active_produces_info_finding():
    findings = run_detections([_architecture_observation("arm64", True)])
    assert any(f.rule_id == "MAC-SYSPROF-001" for f in findings)
    f = next(f for f in findings if f.rule_id == "MAC-SYSPROF-001")
    assert f.severity == Severity.INFO
    assert f.confidence == Confidence.HIGH
    assert f.module_id == "system_profiler"
    assert "Rosetta" in f.title


def test_rosetta_inactive_produces_no_finding():
    assert run_detections([_architecture_observation("arm64", False)]) == []


def test_rosetta_unknown_produces_no_finding_incomplete_not_secure():
    """rosetta_active=None must not match (incomplete is not a finding)."""
    assert run_detections([_architecture_observation("arm64", None)]) == []


def test_intel_architecture_produces_no_finding():
    assert run_detections([_architecture_observation("x86_64", None)]) == []


def test_findings_validate_against_schema():
    findings = run_detections([_architecture_observation("arm64", True)])
    assert findings
    for f in findings:
        jsonschema.validate(f.model_dump(), _FINDING_SCHEMA)
