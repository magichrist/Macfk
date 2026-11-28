"""Tests for DataGuard behavioral detections (agent-08, T-08-05).

Covers: anomalous per-process change rates, baseline-relative detection,
suspected-encryption indicators, file<->network correlation, rule-based
findings from ``rules/ransomware/``, and the hypothesis wording contract:
findings say ``suspicious behavior``, never ``confirmed ransomware`` or
``confirmed exfiltration``. A benign bulk-copy fixture must not be flagged
(false-positive regression). Synthetic fixtures only.
"""

from __future__ import annotations

from modules.data_guard.collectors import (
    ARCHIVE_CREATED,
    FILE_DELETED,
    FILE_MODIFIED,
    FILE_RENAMED,
    NETWORK_TRANSFER,
)
from modules.data_guard.detector import DataGuardDetector

from .conftest import make_event, make_events

RANSOMWARE_RULE_IDS = {
    "MAC-RANSOM-001",
    "MAC-RANSOM-002",
    "MAC-RANSOM-003",
    "MAC-RANSOM-004",
    "MAC-RANSOM-005",
    "MAC-RANSOM-006",
}

CONFIRMED_TERMS = ("confirmed ransomware", "confirmed exfiltration")


def _findings_for(events, baseline=None, rules_dir="rules/ransomware"):
    detector = DataGuardDetector(rules_dir=rules_dir)
    _, findings = detector.analyze(events, baseline=baseline or {}, window_seconds=60.0)
    return findings


def _no_confirmed_wording(findings):
    for finding in findings:
        text = f"{finding.title} {finding.description}".lower()
        for term in CONFIRMED_TERMS:
            assert term not in text, (
                f"finding {finding.rule_id} uses confirmed wording: {text}"
            )


def test_anomalous_modification_rate_produces_suspicious_finding():
    # 72 modifications from one process in one second -> far above 60/min.
    events = make_events(72, event_type=FILE_MODIFIED)
    findings = _findings_for(events)
    assert findings, "expected a ransomware-like behavior finding"
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids & RANSOMWARE_RULE_IDS, rule_ids
    for finding in findings:
        assert finding.severity.value == "HIGH"
        assert finding.confidence.value == "MEDIUM"
        assert "suspicious" in finding.description.lower()
    _no_confirmed_wording(findings)


def test_benign_bulk_copy_is_not_flagged():
    # False-positive regression: ``cp`` is an authorized bulk-copy process;
    # high modification volume from it is a candidate false positive, not
    # ransomware.
    events = make_events(72, event_type=FILE_MODIFIED, name="cp", path="/bin/cp")
    findings = _findings_for(events)
    assert findings == [], (
        f"authorized bulk copy must not produce findings: {[f.rule_id for f in findings]}"
    )


def test_baseline_relative_anomaly():
    # Process normally changes ~5 files/min; 61 modifications in this window
    # exceeds max(absolute 60, baseline 5 * multiplier 10 = 50) -> 60.
    baseline = {"1234:EvilApp": 5.0}
    events = make_events(61, event_type=FILE_MODIFIED)
    detector = DataGuardDetector(rules_dir="rules/ransomware")
    observations, findings = detector.analyze(
        events, baseline=baseline, window_seconds=60.0
    )
    summary = next(
        o for o in observations if o.object_type == "process_file_activity_summary"
    )
    assert summary.attributes["is_anomalous"] is True
    assert summary.attributes["baseline_rate_per_minute"] == 5.0
    assert findings  # rule MAC-RANSOM-001 fires on the anomalous summary


def test_suspected_encryption_extension_rotation():
    events = [
        make_event(
            event_id=f"ev-{i}",
            event_type=FILE_RENAMED,
            file_path=f"/Users/alice/Documents/file{i}.txt",
            target_path=f"/Users/alice/Documents/file{i}.locked",
        )
        for i in range(12)
    ]
    detector = DataGuardDetector(rules_dir="rules/ransomware")
    observations, findings = detector.analyze(events, window_seconds=60.0)
    summary = next(
        o for o in observations if o.object_type == "process_file_activity_summary"
    )
    assert summary.attributes["suspected_encryption"] is True
    assert any(f.rule_id == "MAC-RANSOM-006" for f in findings)
    _no_confirmed_wording(findings)


def test_file_network_correlation_and_exfiltration_finding():
    events = [
        make_event(
            event_id="ev-1",
            event_type=ARCHIVE_CREATED,
            file_path="/Users/alice/Archive.zip",
            size=10_000,
        ),
        make_event(
            event_id="ev-2",
            event_type=NETWORK_TRANSFER,
            file_path="https://example.bad/stream",
            bytes_transferred=2_000_000_000,
        ),
    ]
    detector = DataGuardDetector(rules_dir="rules/ransomware")
    observations, findings = detector.analyze(events, window_seconds=60.0)
    correlation = next(
        o for o in observations if o.object_type == "file_network_correlation"
    )
    assert correlation.attributes["large_transfer"] is True
    assert any(f.rule_id == "MAC-RANSOM-004" for f in findings)
    _no_confirmed_wording(findings)


def test_deletion_and_rename_rules():
    events = make_events(41, event_type=FILE_DELETED)
    findings = _findings_for(events)
    assert any(f.rule_id == "MAC-RANSOM-003" for f in findings)
    _no_confirmed_wording(findings)

    events = make_events(41, event_type=FILE_RENAMED)
    findings = _findings_for(events)
    assert any(f.rule_id == "MAC-RANSOM-002" for f in findings)
    _no_confirmed_wording(findings)


def test_detector_without_rules_dir_never_crashes():
    detector = DataGuardDetector(rules_dir=None)
    events = make_events(72, event_type=FILE_MODIFIED)
    observations, findings = detector.analyze(events, window_seconds=60.0)
    assert findings == []
    assert any(o.object_type == "process_file_activity_summary" for o in observations)


def test_anomaly_requires_minimum_event_count():
    # Nine modifications spread over eight minutes: rate (~1/min) is below
    # the 60/min threshold and the count is below min_events_for_anomaly=10,
    # so the detector's anomaly flag stays off and no rate-based rule fires.
    events = [
        make_event(
            event_id=f"ev-{i}",
            event_type=FILE_MODIFIED,
            timestamp=f"2026-01-01T00:{i:02d}:00+00:00",
        )
        for i in range(9)
    ]
    detector = DataGuardDetector(rules_dir="rules/ransomware")
    observations, findings = detector.analyze(events, window_seconds=60.0)
    assert findings == []
    summary = next(
        o for o in observations if o.object_type == "process_file_activity_summary"
    )
    assert summary.attributes["is_anomalous"] is False
