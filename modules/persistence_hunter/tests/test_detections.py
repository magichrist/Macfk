"""Tests for PersistenceHunter detection rules. Synthetic observations only."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
from persistence_hunter.detections import PersistenceDetections

from core.contracts.enums import Confidence, Severity

FINDING_SCHEMA = json.loads(
    Path(__file__)
    .resolve()
    .parents[3]
    .joinpath("schemas", "finding.schema.json")
    .read_text()
)


def _obs(attributes: dict, observation_id="obs-1") -> dict:
    return {
        "observation_id": observation_id,
        "module_id": "persistence_hunter",
        "source": "launchd_plist",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "persistence_item",
        "object_identifier": "/Library/LaunchAgents/com.example.plist",
        "attributes": attributes,
        "evidence_reference": None,
    }


def _base() -> dict:
    return _obs(
        {
            "label": "com.example.item",
            "domain": "user",
            "source_path": "/Users/alice/Library/LaunchAgents/com.example.item.plist",
            "persistence": {
                "configured": True,
                "loaded": True,
                "running": False,
                "enabled": True,
                "condition": False,
                "duplicate_label": False,
            },
            "executable": {
                "path": "/usr/local/bin/good",
                "args": [],
                "exists": True,
                "sha256": "0123abcd",
            },
            "permissions": {
                "uid": 501,
                "gid": 20,
                "owner": "alice",
                "group": "staff",
                "mode": "-rw-r--r--",
                "octal": "0644",
                "world_writable": False,
                "owned_by_root": False,
                "size": 400,
            },
            "code_signing": {
                "signed": True,
                "status": "signed",
                "signer": "developer_id",
                "team_id": "ABCD1234",
                "signing_identifier": "com.example.item",
                "notarized": True,
                "authorities": [],
                "error": None,
            },
            "launchd": {
                "run_at_load": True,
                "keep_alive": False,
                "on_demand": False,
                "limit_load_to_session_type": None,
                "start_interval": None,
            },
        }
    )


def test_detects_temporary_executable():
    obs = _base()
    obs["attributes"]["executable"]["path"] = "/tmp/evil.app/Contents/MacOS/evil"
    findings = PersistenceDetections().evaluate(obs)
    rule_ids = {f.rule_id for f in findings}
    assert "MAC-PERSIST-001" in rule_ids
    f = next(f for f in findings if f.rule_id == "MAC-PERSIST-001")
    assert f.severity == Severity.HIGH
    assert f.confidence == Confidence.HIGH
    assert f.module_id == "persistence_hunter"
    assert f.status == "new"
    assert f.related_observations == ["obs-1"]


def test_temporary_executable_disabled_no_finding():
    obs = _base()
    obs["attributes"]["executable"]["path"] = "/tmp/evil.app/Contents/MacOS/evil"
    obs["attributes"]["persistence"]["enabled"] = False
    findings = PersistenceDetections().evaluate(obs)
    assert "MAC-PERSIST-001" not in {f.rule_id for f in findings}


def test_temporary_executable_not_under_tmp_no_finding():
    obs = _base()
    obs["attributes"]["executable"]["path"] = "/Applications/Good.app"
    findings = PersistenceDetections().evaluate(obs)
    assert "MAC-PERSIST-001" not in {f.rule_id for f in findings}


def test_detects_missing_executable():
    obs = _base()
    obs["attributes"]["executable"]["path"] = (
        "/Library/PrivilegedHelperTools/com.example.gone"
    )
    obs["attributes"]["executable"]["exists"] = False
    findings = PersistenceDetections().evaluate(obs)
    assert "MAC-PERSIST-002" in {f.rule_id for f in findings}


def test_detects_world_writable():
    obs = _base()
    obs["attributes"]["permissions"]["world_writable"] = True
    findings = PersistenceDetections().evaluate(obs)
    assert "MAC-PERSIST-003" in {f.rule_id for f in findings}


def test_detects_system_item_not_root_owned():
    obs = _base()
    obs["attributes"]["domain"] = "system"
    obs["attributes"]["permissions"]["owned_by_root"] = False
    findings = PersistenceDetections().evaluate(obs)
    assert "MAC-PERSIST-004" in {f.rule_id for f in findings}


def test_detects_unsigned_executable():
    obs = _base()
    obs["attributes"]["code_signing"]["signed"] = False
    obs["attributes"]["code_signing"]["status"] = "unsigned"
    findings = PersistenceDetections().evaluate(obs)
    assert "MAC-PERSIST-005" in {f.rule_id for f in findings}
    f = next(f for f in findings if f.rule_id == "MAC-PERSIST-005")
    assert f.severity == Severity.MEDIUM
    assert f.confidence == Confidence.MEDIUM


def test_unsigned_but_disabled_no_finding():
    obs = _base()
    obs["attributes"]["code_signing"]["signed"] = False
    obs["attributes"]["persistence"]["enabled"] = False
    findings = PersistenceDetections().evaluate(obs)
    assert "MAC-PERSIST-005" not in {f.rule_id for f in findings}


def test_apple_signed_root_owned_item_no_findings():
    """False-positive regression: a legitimate Apple LaunchDaemon is silent."""
    obs = _base()
    obs["attributes"]["domain"] = "system"
    obs["attributes"]["permissions"]["owned_by_root"] = True
    obs["attributes"]["code_signing"]["signer"] = "apple"
    obs["attributes"]["executable"]["path"] = "/usr/libexec/sysd"
    findings = PersistenceDetections().evaluate(obs)
    assert findings == []


def test_detects_duplicate_label():
    obs = _base()
    obs["attributes"]["persistence"]["duplicate_label"] = True
    findings = PersistenceDetections().evaluate(obs)
    assert "MAC-PERSIST-006" in {f.rule_id for f in findings}
    f = next(f for f in findings if f.rule_id == "MAC-PERSIST-006")
    assert f.severity == Severity.LOW


def test_findings_validate_against_schema():
    obs = _base()
    obs["attributes"]["executable"]["path"] = "/tmp/evil.app/Contents/MacOS/evil"
    findings = PersistenceDetections().evaluate(obs)
    assert findings
    for f in findings:
        jsonschema.validate(f.model_dump(), FINDING_SCHEMA)


def test_evaluate_accepts_dict_observation():
    obs = _base()
    obs["attributes"]["executable"]["path"] = "/tmp/evil.app/Contents/MacOS/evil"
    findings = PersistenceDetections().evaluate(dict(obs))
    assert "MAC-PERSIST-001" in {f.rule_id for f in findings}


def test_evaluate_many():
    obs_a = _base()
    obs_a["attributes"]["executable"]["path"] = "/tmp/evil.app/Contents/MacOS/evil"
    obs_b = _base()
    obs_b["attributes"]["executable"]["path"] = "/tmp/also-evil.app"
    findings = PersistenceDetections().evaluate_many([obs_a, obs_b])
    temp_findings = [f for f in findings if f.rule_id == "MAC-PERSIST-001"]
    assert len(temp_findings) == 2
