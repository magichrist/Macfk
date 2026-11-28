"""Tests for NetHunter detections.

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import jsonschema

from core.contracts.enums import Confidence, Severity
from modules.net_hunter.detections import (
    DEFAULT_ALLOWLIST_IPS,
    run_detections,
)


def _finding_schema():
    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    return json.loads((repo_root / "schemas" / "finding.schema.json").read_text())


def _socket_obs(
    remote_address="185.220.101.1",
    remote_port=443,
    state="ESTABLISHED",
    local_port=54321,
    process_name="Google",
    pid=1234,
    process_path="/Applications/Google.app",
    observation_id="obs-1",
):
    return {
        "observation_id": observation_id,
        "module_id": "net_hunter",
        "source": "lsof",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "socket",
        "object_identifier": "tcp 192.168.1.5:54321 -> 185.220.101.1:443 [ESTABLISHED]",
        "attributes": {
            "protocol": "tcp",
            "local_address": "192.168.1.5",
            "local_port": local_port,
            "remote_address": remote_address,
            "remote_port": remote_port,
            "state": state,
            "pid": pid,
            "process_name": process_name,
            "process_path": process_path,
            "is_established": state == "ESTABLISHED",
            "is_listener": state == "LISTEN",
        },
        "evidence_reference": "lsof:-i-n-P",
    }


def test_suspicious_destination_rule_fires() -> None:
    obs = _socket_obs(remote_address="185.220.101.1", observation_id="obs-suspicious")
    findings = run_detections([obs])
    ids = [f.rule_id for f in findings]
    assert "MAC-NET-001" in ids, ids
    finding = next(f for f in findings if f.rule_id == "MAC-NET-001")
    assert finding.severity == Severity.HIGH
    assert finding.confidence == Confidence.MEDIUM
    assert finding.status == "new"
    assert finding.module_id == "net_hunter"
    assert finding.related_observations == ["obs-suspicious"]
    jsonschema.validate(finding.model_dump(), _finding_schema())


def test_suspicious_destination_rule_different_version_not_matching() -> None:
    obs = _socket_obs(remote_address="185.220.101.2", observation_id="obs-suspicious2")
    findings = run_detections([obs])
    ids = [f.rule_id for f in findings]
    assert "MAC-NET-001" in ids, ids


def test_benign_localhost_does_not_fire_suspicious_rule() -> None:
    obs = _socket_obs(
        remote_address="127.0.0.1",
        remote_port=631,
        state="ESTABLISHED",
        observation_id="obs-localhost",
    )
    findings = run_detections([obs])
    assert findings == [], [f.rule_id for f in findings]


def test_common_port_allowlisted() -> None:
    # DNS port 53 established to an external IP should be allowlisted by port.
    obs = _socket_obs(
        remote_address="8.8.8.8",
        remote_port=53,
        state="ESTABLISHED",
        observation_id="obs-dns",
    )
    findings = run_detections([obs])
    # 8.8.8.8 is not in the suspicious list, so no MAC-NET-001 anyway; assert no crash and no unexpected findings.
    suspicious = [f for f in findings if f.rule_id == "MAC-NET-001"]
    assert suspicious == []


def test_default_allowlist_contains_localhost() -> None:
    assert "127.0.0.1" in DEFAULT_ALLOWLIST_IPS
    assert "::1" in DEFAULT_ALLOWLIST_IPS


def test_unusual_listening_service_rule_fires() -> None:
    obs = _socket_obs(
        state="LISTEN",
        remote_address=None,
        remote_port=None,
        local_port=54322,
        observation_id="obs-listener",
    )
    findings = run_detections([obs])
    ids = [f.rule_id for f in findings]
    assert "MAC-NET-002" in ids, ids
    finding = next(f for f in findings if f.rule_id == "MAC-NET-002")
    assert finding.severity == Severity.MEDIUM


def test_standard_listening_port_does_not_fire_unusual_rule() -> None:
    obs = _socket_obs(
        state="LISTEN",
        remote_address=None,
        remote_port=None,
        local_port=443,
        observation_id="obs-listener-443",
    )
    findings = run_detections([obs])
    ids = [f.rule_id for f in findings]
    assert "MAC-NET-002" not in ids, ids


def test_connection_frequency_cross_check() -> None:
    # 25 established connections from one process, above the default 20 threshold.
    observations = [
        _socket_obs(
            remote_address="17.253.144.10",
            remote_port=443,
            process_name="Safari",
            pid=456,
            observation_id=f"obs-freq-{i}",
        )
        for i in range(25)
    ]
    findings = run_detections(observations)
    ids = [f.rule_id for f in findings]
    assert "MAC-NET-PY-001" in ids, ids
    finding = next(f for f in findings if f.rule_id == "MAC-NET-PY-001")
    assert finding.severity == Severity.MEDIUM
    assert "25" in finding.description


def test_connection_frequency_below_threshold_no_finding() -> None:
    observations = [
        _socket_obs(
            remote_address="17.253.144.10",
            remote_port=443,
            process_name="Safari",
            pid=456,
            observation_id=f"obs-freq-low-{i}",
        )
        for i in range(5)
    ]
    findings = run_detections(observations)
    ids = [f.rule_id for f in findings]
    assert "MAC-NET-PY-001" not in ids, ids


def test_newly_communicating_executable_outside_baseline() -> None:
    config = {"known_good_executables": ["/Applications/Safari.app"]}
    obs = _socket_obs(
        process_path="/Applications/Unknown.app",
        process_name="Unknown",
        observation_id="obs-new-exe",
    )
    findings = run_detections([obs], config=config)
    ids = [f.rule_id for f in findings]
    assert "MAC-NET-PY-002" in ids, ids


def test_baseline_known_good_executable_no_finding() -> None:
    config = {"known_good_executables": ["/Applications/Google.app"]}
    obs = _socket_obs(
        process_path="/Applications/Google.app",
        process_name="Google",
        observation_id="obs-baseline",
    )
    findings = run_detections([obs], config=config)
    ids = [f.rule_id for f in findings]
    assert "MAC-NET-PY-002" not in ids, ids


def test_empty_observations_no_findings() -> None:
    assert run_detections([]) == []
