"""Tests for ProcHunter detection rules. Synthetic observations only."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
from proc_hunter.detections import ProcDetections

from core.contracts.enums import Confidence, Severity

FINDING_SCHEMA = json.loads(
    Path(__file__)
    .resolve()
    .parents[3]
    .joinpath("schemas", "finding.schema.json")
    .read_text()
)


def _base() -> dict:
    return {
        "observation_id": "obs-1",
        "module_id": "proc_hunter",
        "source": "ps",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "process",
        "object_identifier": "4321",
        "attributes": {
            "process": {
                "pid": 4321,
                "ppid": 1,
                "uid": 501,
                "gid": 20,
                "user": "alice",
                "group": "staff",
                "name": "Example",
                "path": "/Applications/Example.app/Contents/MacOS/Example",
                "args": [],
                "start_time": "2026-01-01T00:00:00+00:00",
                "cpu_percent": 2.5,
                "mem_bytes": 1024000,
            },
            "parent": {
                "pid": 1,
                "name": "launchd",
                "path": "/sbin/launchd",
            },
            "executable": {
                "path": "/Applications/Example.app/Contents/MacOS/Example",
                "args": [],
                "exists": True,
                "sha256": "0123abcd",
            },
            "code_signing": {
                "signed": True,
                "status": "signed",
                "signer": "developer_id",
                "team_id": "ABCD1234",
                "signing_identifier": "com.example.Example",
                "notarized": True,
                "authorities": [],
                "error": None,
            },
        },
        "evidence_reference": None,
    }


def test_office_launched_interpreter_fires():
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["name"] = "osascript"
    obs["attributes"]["parent"]["name"] = "Microsoft Word"
    findings = ProcDetections().evaluate(obs)
    rule_ids = {f.rule_id for f in findings}
    assert "MAC-PROC-001" in rule_ids
    f = next(f for f in findings if f.rule_id == "MAC-PROC-001")
    assert f.severity == Severity.HIGH
    assert f.confidence == Confidence.HIGH
    assert f.module_id == "proc_hunter"


def test_terminal_launched_interpreter_no_office_finding():
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["name"] = "bash"
    obs["attributes"]["parent"]["name"] = "Terminal"
    findings = ProcDetections().evaluate(obs)
    assert "MAC-PROC-001" not in {f.rule_id for f in findings}


def test_unsigned_temp_executable_fires():
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["name"] = "evil"
    obs["attributes"]["executable"]["path"] = "/tmp/evil.app/Contents/MacOS/evil"
    obs["attributes"]["code_signing"]["signed"] = False
    obs["attributes"]["code_signing"]["status"] = "unsigned"
    obs["attributes"]["code_signing"]["signer"] = "none"
    findings = ProcDetections().evaluate(obs)
    assert "MAC-PROC-002" in {f.rule_id for f in findings}


def test_apple_signed_temp_executable_no_finding():
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["name"] = "evil"
    obs["attributes"]["executable"]["path"] = "/tmp/evil.app/Contents/MacOS/evil"
    obs["attributes"]["code_signing"]["signed"] = True
    obs["attributes"]["code_signing"]["signer"] = "apple"
    findings = ProcDetections().evaluate(obs)
    assert "MAC-PROC-002" not in {f.rule_id for f in findings}


def test_apple_impersonation_fires():
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["name"] = "com.apple.Helper"
    obs["attributes"]["process"]["path"] = (
        "/Users/alice/Library/Application Support/com.apple.Helper"
    )
    obs["attributes"]["code_signing"]["signer"] = "developer_id"
    findings = ProcDetections().evaluate(obs)
    assert "MAC-PROC-003" in {f.rule_id for f in findings}


def test_apple_signed_apple_named_no_finding():
    """False-positive regression: Apple-signed Apple-named process is silent."""
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["name"] = "com.apple.Safari"
    obs["attributes"]["process"]["path"] = (
        "/Applications/Safari.app/Contents/MacOS/Safari"
    )
    obs["attributes"]["code_signing"]["signer"] = "apple"
    obs["attributes"]["parent"] = {"pid": 1, "name": "launchd", "path": "/sbin/launchd"}
    findings = ProcDetections().evaluate(obs)
    assert "MAC-PROC-003" not in {f.rule_id for f in findings}


def test_root_process_from_user_dir_fires():
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["uid"] = 0
    obs["attributes"]["process"]["user"] = "root"
    obs["attributes"]["executable"]["path"] = "/Users/alice/bin/root-tool"
    findings = ProcDetections().evaluate(obs)
    assert "MAC-PROC-004" in {f.rule_id for f in findings}


def test_non_root_process_from_user_dir_no_finding():
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["uid"] = 501
    obs["attributes"]["executable"]["path"] = "/Users/alice/bin/normal-app"
    findings = ProcDetections().evaluate(obs)
    assert "MAC-PROC-004" not in {f.rule_id for f in findings}


def test_interpreter_unexpected_parent_fires():
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["name"] = "python3"
    obs["attributes"]["parent"]["name"] = "ExampleAgent"
    findings = ProcDetections().evaluate(obs)
    assert "MAC-PROC-005" in {f.rule_id for f in findings}


def test_interpreter_expected_parent_no_finding():
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["name"] = "python3"
    obs["attributes"]["parent"]["name"] = "launchd"
    findings = ProcDetections().evaluate(obs)
    assert "MAC-PROC-005" not in {f.rule_id for f in findings}


def test_ad_hoc_signed_fires():
    obs = copy.deepcopy(_base())
    obs["attributes"]["code_signing"]["signer"] = "ad_hoc"
    findings = ProcDetections().evaluate(obs)
    assert "MAC-PROC-006" in {f.rule_id for f in findings}


def test_findings_validate_against_schema():
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["name"] = "osascript"
    obs["attributes"]["parent"]["name"] = "Microsoft Word"
    findings = ProcDetections().evaluate(obs)
    assert findings
    for f in findings:
        jsonschema.validate(f.model_dump(), FINDING_SCHEMA)


def test_evaluate_accepts_dict_observation():
    obs = copy.deepcopy(_base())
    obs["attributes"]["process"]["name"] = "osascript"
    obs["attributes"]["parent"]["name"] = "Microsoft Word"
    findings = ProcDetections().evaluate(dict(obs))
    assert "MAC-PROC-001" in {f.rule_id for f in findings}
