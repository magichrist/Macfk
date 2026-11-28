"""Tests for LogHunter detections.

Synthetic observations only; nothing depends on the developer's live Mac.
"""

import jsonschema

from core.contracts.enums import Confidence, Severity
from modules.log_hunter.detections import run_detections


def _finding_schema():
    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    return json.loads((repo_root / "schemas" / "finding.schema.json").read_text())


def _obs(
    event_type,
    process="opendirectoryd",
    pid=100,
    user="bob",
    uid=502,
    message="auth failure",
    start_time="2026-01-01T09:00:00+00:00",
    observation_id="obs",
    timestamp="2026-01-01T10:00:00+00:00",
):
    return {
        "observation_id": observation_id,
        "module_id": "log_hunter",
        "source": "unified_log",
        "timestamp": timestamp,
        "object_type": "log_event",
        "object_identifier": f"{event_type}:{pid}:{timestamp}",
        "attributes": {
            "event_type": event_type,
            "process": process,
            "pid": pid,
            "process_start_time": start_time,
            "subsystem": "com.apple.example",
            "category": "auth",
            "message": message,
            "user": user,
            "uid": uid,
            "process_identity": {"pid": pid, "name": process, "start_time": start_time},
            "user_identity": {"uid": uid, "username": user},
            "object_identity": {"subsystem": "com.apple.example", "category": "auth"},
            "event_source": "unified_log",
        },
        "evidence_reference": "log_hunter:unified_log:log_event",
    }


def test_single_sudo_event_finding() -> None:
    obs = _obs(
        event_type="sudo",
        process="sudo",
        pid=100,
        user="alice",
        uid=501,
        message="user alice ran /usr/bin/su",
        observation_id="obs-sudo",
    )
    findings = run_detections([obs])
    ids = [f.rule_id for f in findings]
    assert "MAC-LOG-SUDO" in ids, ids
    finding = next(f for f in findings if f.rule_id == "MAC-LOG-SUDO")
    assert finding.severity == Severity.INFO
    assert finding.confidence == Confidence.MEDIUM
    assert finding.status == "new"
    assert finding.module_id == "log_hunter"
    assert finding.related_observations == ["obs-sudo"]
    jsonschema.validate(finding.model_dump(), _finding_schema())


def test_repeated_auth_failures_above_threshold() -> None:
    # 6 failures for bob within one minute, default threshold 5.
    observations = [
        _obs(
            event_type="auth_failure",
            process="opendirectoryd",
            pid=102,
            user="bob",
            observation_id=f"obs-auth-{i}",
            timestamp=f"2026-01-01T10:0{i}:00+00:00",
        )
        for i in range(6)
    ]
    findings = run_detections(observations)
    ids = [f.rule_id for f in findings]
    assert "MAC-LOG-REPEATED_AUTH_FAILURES" in ids, ids
    finding = next(f for f in findings if f.rule_id == "MAC-LOG-REPEATED_AUTH_FAILURES")
    assert finding.severity == Severity.MEDIUM
    assert finding.confidence == Confidence.HIGH
    assert "6" in finding.description


def test_repeated_auth_failures_below_threshold_no_finding() -> None:
    # 3 failures for alice, below default threshold 5.
    observations = [
        _obs(
            event_type="auth_failure",
            process="opendirectoryd",
            pid=103,
            user="alice",
            observation_id=f"obs-auth-low-{i}",
            timestamp=f"2026-01-01T10:0{i}:00+00:00",
        )
        for i in range(3)
    ]
    findings = run_detections(observations)
    ids = [f.rule_id for f in findings]
    assert "MAC-LOG-REPEATED_AUTH_FAILURES" not in ids, ids


def test_repeated_auth_failures_custom_threshold() -> None:
    config = {"detection": {"auth_failure_threshold": 10}}
    observations = [
        _obs(
            event_type="auth_failure",
            process="opendirectoryd",
            pid=102,
            user="bob",
            observation_id=f"obs-auth-custom-{i}",
            timestamp=f"2026-01-01T10:0{i}:00+00:00",
        )
        for i in range(6)
    ]
    findings = run_detections(observations, config=config)
    ids = [f.rule_id for f in findings]
    assert "MAC-LOG-REPEATED_AUTH_FAILURES" not in ids, ids


def test_unexpected_service_activation_finding() -> None:
    obs = _obs(
        event_type="launchd",
        process="launchd",
        pid=1,
        user="root",
        uid=0,
        message="com.example.unknown.service started",
        observation_id="obs-launchd",
    )
    findings = run_detections([obs])
    ids = [f.rule_id for f in findings]
    assert "MAC-LOG-UNEXPECTED_SERVICE_ACTIVATION" in ids, ids


def test_known_good_service_not_flagged() -> None:
    obs = _obs(
        event_type="launchd",
        process="launchd",
        pid=1,
        user="root",
        uid=0,
        message="com.apple.known.service started",
        observation_id="obs-launchd-known",
    )
    config = {"detection": {"known_good_launchd_labels": ["com.apple."]}}
    findings = run_detections([obs], config=config)
    ids = [f.rule_id for f in findings]
    assert "MAC-LOG-UNEXPECTED_SERVICE_ACTIVATION" not in ids, ids


def test_detection_disabled_via_config() -> None:
    config = {"detection": {"enabled": False}}
    obs = _obs(
        event_type="sudo",
        process="sudo",
        pid=100,
        user="alice",
        uid=501,
        observation_id="obs-sudo-disabled",
    )
    assert run_detections([obs], config=config) == []


def test_empty_observations_no_findings() -> None:
    assert run_detections([]) == []
