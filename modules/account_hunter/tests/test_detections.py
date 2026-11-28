"""Tests for AccountHunter detection rules. Synthetic observations only."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
from account_hunter.detections import AccountDetections

from core.contracts.enums import Confidence, Severity

FINDING_SCHEMA = json.loads(
    Path(__file__)
    .resolve()
    .parents[3]
    .joinpath("schemas", "finding.schema.json")
    .read_text()
)


def _base_account() -> dict:
    return {
        "observation_id": "obs-1",
        "module_id": "account_hunter",
        "source": "dslocal",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "account",
        "object_identifier": "eve",
        "attributes": {
            "account": {
                "username": "eve",
                "uid": 503,
                "gid": 20,
                "shell": "/bin/zsh",
                "home": "/Users/eve",
                "realname": "Eve Example",
                "account_type": "local",
                "is_admin": True,
                "is_expected": False,
                "created": None,
                "created_recently": False,
            }
        },
        "evidence_reference": None,
    }


def _base_ssh() -> dict:
    return {
        "observation_id": "obs-2",
        "module_id": "account_hunter",
        "source": "ssh_authorized_keys",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "ssh_authorized_key",
        "object_identifier": "alice:deadbeefcafe",
        "attributes": {
            "ssh": {
                "username": "alice",
                "fingerprint": "deadbeefcafe",
                "key_type": "ssh-rsa",
                "comment": "alice@example",
                "expected": False,
            }
        },
        "evidence_reference": None,
    }


def _base_remote_login() -> dict:
    return {
        "observation_id": "obs-3",
        "module_id": "account_hunter",
        "source": "systemsetup",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "remote_login",
        "object_identifier": "remote_login",
        "attributes": {"remote_login": {"enabled": True, "expected": False}},
        "evidence_reference": None,
    }


def test_unexpected_administrator_fires():
    findings = AccountDetections().evaluate(_base_account())
    assert "MAC-ACCT-001" in {f.rule_id for f in findings}
    f = next(f for f in findings if f.rule_id == "MAC-ACCT-001")
    assert f.severity == Severity.MEDIUM
    assert f.confidence == Confidence.MEDIUM


def test_expected_administrator_no_finding():
    obs = copy.deepcopy(_base_account())
    obs["attributes"]["account"]["is_expected"] = True
    findings = AccountDetections().evaluate(obs)
    assert "MAC-ACCT-001" not in {f.rule_id for f in findings}


def test_root_admin_no_finding():
    obs = copy.deepcopy(_base_account())
    obs["attributes"]["account"]["username"] = "root"
    findings = AccountDetections().evaluate(obs)
    assert "MAC-ACCT-001" not in {f.rule_id for f in findings}


def test_unexpected_ssh_key_fires():
    findings = AccountDetections().evaluate(_base_ssh())
    assert "MAC-ACCT-002" in {f.rule_id for f in findings}


def test_expected_ssh_key_no_finding():
    obs = copy.deepcopy(_base_ssh())
    obs["attributes"]["ssh"]["expected"] = True
    findings = AccountDetections().evaluate(obs)
    assert "MAC-ACCT-002" not in {f.rule_id for f in findings}


def test_unexpected_remote_login_fires():
    findings = AccountDetections().evaluate(_base_remote_login())
    assert "MAC-ACCT-003" in {f.rule_id for f in findings}


def test_expected_remote_login_no_finding():
    obs = copy.deepcopy(_base_remote_login())
    obs["attributes"]["remote_login"]["expected"] = True
    findings = AccountDetections().evaluate(obs)
    assert "MAC-ACCT-003" not in {f.rule_id for f in findings}


def test_new_account_fires():
    obs = copy.deepcopy(_base_account())
    obs["attributes"]["account"]["is_admin"] = False
    obs["attributes"]["account"]["created_recently"] = True
    findings = AccountDetections().evaluate(obs)
    assert "MAC-ACCT-004" in {f.rule_id for f in findings}


def test_new_service_account_no_finding():
    obs = copy.deepcopy(_base_account())
    obs["attributes"]["account"]["is_admin"] = False
    obs["attributes"]["account"]["account_type"] = "service"
    obs["attributes"]["account"]["created_recently"] = True
    findings = AccountDetections().evaluate(obs)
    assert "MAC-ACCT-004" not in {f.rule_id for f in findings}


def test_failed_login_count_fires():
    obs = {
        "observation_id": "obs-4",
        "module_id": "account_hunter",
        "source": "auth_log",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "authentication",
        "object_identifier": "authentication",
        "attributes": {"authentication": {"failed_count": 12}},
        "evidence_reference": None,
    }
    findings = AccountDetections().evaluate(obs)
    assert "MAC-ACCT-005" in {f.rule_id for f in findings}


def test_failed_login_count_below_threshold_no_finding():
    obs = {
        "observation_id": "obs-4",
        "module_id": "account_hunter",
        "source": "auth_log",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "authentication",
        "object_identifier": "authentication",
        "attributes": {"authentication": {"failed_count": 3}},
        "evidence_reference": None,
    }
    findings = AccountDetections().evaluate(obs)
    assert "MAC-ACCT-005" not in {f.rule_id for f in findings}


def test_findings_validate_against_schema():
    findings = AccountDetections().evaluate(_base_account())
    assert findings
    for f in findings:
        jsonschema.validate(f.model_dump(), FINDING_SCHEMA)


def test_evaluate_accepts_dict_observation():
    findings = AccountDetections().evaluate(dict(_base_account()))
    assert "MAC-ACCT-001" in {f.rule_id for f in findings}
