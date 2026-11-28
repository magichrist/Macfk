"""Tests for PrivacyHunter detection rules. Synthetic observations only."""

from __future__ import annotations

import json
import time
from pathlib import Path

import jsonschema
from privacy_hunter.detections import run_detections

from core.contracts.enums import Confidence, Severity

_FINDING_SCHEMA = json.loads(
    Path("schemas/finding.schema.json").read_text(encoding="utf-8")
)


def _obs(attributes: dict, observation_id="obs-1") -> dict:
    return {
        "observation_id": observation_id,
        "module_id": "privacy_hunter",
        "source": "tcc_db",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "tcc_permission",
        "object_identifier": f"{attributes.get('bundle_id', 'app')}/{attributes.get('purpose', 'x')}",
        "attributes": attributes,
        "evidence_reference": None,
    }


def _grant(
    purpose, bundle_id="com.example.app", signed=False, apple=False, team_id=None
):
    return {
        "purpose": purpose,
        "bundle_id": bundle_id,
        "granted": True,
        "bundle_signed": signed,
        "is_apple": apple,
        "team_id": team_id,
    }


def test_unsigned_accessibility_produces_finding():
    findings = run_detections(
        [_obs(_grant("Accessibility", signed=False, apple=False))]
    )
    rule_ids = {f.rule_id for f in findings}
    assert "MAC-PRIV-001" in rule_ids
    f = next(f for f in findings if f.rule_id == "MAC-PRIV-001")
    assert f.severity == Severity.HIGH
    assert f.confidence == Confidence.HIGH
    assert f.module_id == "privacy_hunter"
    assert f.status == "new"
    assert f.related_observations == ["obs-1"]


def test_apple_signed_accessibility_no_finding():  # false-positive regression
    findings = run_detections([_obs(_grant("Accessibility", signed=True, apple=True))])
    assert findings == []


def test_denied_accessibility_no_finding():
    attributes = _grant("Accessibility", signed=False, apple=False)
    attributes["granted"] = False
    findings = run_detections([_obs(attributes)])
    assert findings == []


def test_unsigned_full_disk_access_produces_finding():
    findings = run_detections(
        [_obs(_grant("Full Disk Access", signed=False, apple=False))]
    )
    assert any(f.rule_id == "MAC-PRIV-002" for f in findings)


def test_sensitive_permission_non_apple_produces_finding():
    findings = run_detections(
        [_obs(_grant("Screen Recording", signed=False, apple=False))]
    )
    assert any(f.rule_id == "MAC-PRIV-003" for f in findings)


def test_apple_app_screen_recording_no_finding():  # false-positive regression
    findings = run_detections(
        [_obs(_grant("Screen Recording", signed=True, apple=True))]
    )
    assert findings == []


def test_accessibility_plus_screen_recording_combo():
    attributes_a = _grant(
        "Accessibility", bundle_id="com.example.spy", signed=False, apple=False
    )
    attributes_s = _grant(
        "Screen Recording", bundle_id="com.example.spy", signed=False, apple=False
    )
    findings = run_detections(
        [
            _obs(attributes_a, observation_id="obs-a"),
            _obs(attributes_s, observation_id="obs-s"),
        ]
    )
    combo = [f for f in findings if f.rule_id == "MAC-PRIV-PY-001"]
    assert len(combo) == 1
    assert combo[0].severity == Severity.MEDIUM
    assert combo[0].confidence == Confidence.MEDIUM


def test_accessibility_alone_no_combo_finding():
    findings = run_detections(
        [
            _obs(
                _grant(
                    "Accessibility",
                    bundle_id="com.example.app",
                    signed=False,
                    apple=False,
                )
            )
        ]
    )
    assert not any(f.rule_id == "MAC-PRIV-PY-001" for f in findings)


def test_recently_modified_permission_produces_finding():
    recent = str(time.time())  # seconds since epoch, "now"
    attributes = _grant("Full Disk Access", signed=False, apple=False)
    attributes["last_modified"] = recent
    findings = run_detections([_obs(attributes)])
    py = [f for f in findings if f.rule_id == "MAC-PRIV-PY-002"]
    assert len(py) == 1


def test_old_modification_no_finding():
    old = str(time.time() - 8 * 86400)  # 8 days ago
    attributes = _grant("Full Disk Access", signed=False, apple=False)
    attributes["last_modified"] = old
    findings = run_detections([_obs(attributes)])
    assert not any(f.rule_id == "MAC-PRIV-PY-002" for f in findings)


def test_findings_validate_against_schema():
    findings = run_detections(
        [_obs(_grant("Accessibility", signed=False, apple=False))]
    )
    assert findings
    for f in findings:
        jsonschema.validate(f.model_dump(), _FINDING_SCHEMA)
