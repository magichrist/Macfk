"""Cross-module false-positive regression suite (T-10-04).

Collects module agents' regression fixtures into a cross-module suite and
asserts that known-benign synthetic observations produce no findings, while
regression guards confirm detection still fires for duplicate launchd labels
and unsigned executables. Synthetic only; no live Mac dependency.
"""

from __future__ import annotations

from core.contracts import Observation
from modules.malware_hunter.detections import DetectionRunner
from modules.persistence_hunter.detections import PersistenceDetections

DETECTOR = PersistenceDetections()


def _benign_apple_persistence_obs() -> dict:
    """A legitimate Apple LaunchDaemon: signed, root-owned, system domain."""
    return {
        "observation_id": "obs-benign-apple-sysd",
        "module_id": "persistence_hunter",
        "source": "launchd_plist",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "persistence_item",
        "object_identifier": "/usr/libexec/sysd",
        "attributes": {
            "label": "com.apple.sysd",
            "domain": "system",
            "source_path": "/usr/libexec/sysd",
            "persistence": {
                "configured": True,
                "loaded": True,
                "running": False,
                "enabled": True,
                "condition": False,
                "duplicate_label": False,
            },
            "executable": {
                "path": "/usr/libexec/sysd",
                "args": [],
                "exists": True,
                "sha256": "0123abcd",
            },
            "permissions": {
                "uid": 0,
                "gid": 0,
                "owner": "root",
                "group": "wheel",
                "mode": "-rwxr-xr-x",
                "octal": "0755",
                "world_writable": False,
                "owned_by_root": True,
                "size": 400,
            },
            "code_signing": {
                "signed": True,
                "status": "signed",
                "signer": "apple",
                "team_id": "ABCD1234",
                "signing_identifier": "com.apple.sysd",
                "notarized": True,
                "authorities": ["Apple"],
                "error": None,
            },
            "launchd": {
                "run_at_load": True,
                "keep_alive": False,
                "on_demand": False,
                "limit_load_to_session_type": None,
                "start_interval": None,
            },
        },
    }


def _benign_signed_app_obs() -> dict:
    """A signed third-party app in /Applications: not suspicious."""
    return {
        "observation_id": "obs-benign-app",
        "module_id": "persistence_hunter",
        "source": "launchd_plist",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "object_type": "persistence_item",
        "object_identifier": "/Applications/Good.app",
        "attributes": {
            "label": "com.example.good",
            "domain": "user",
            "source_path": "/Applications/Good.app/Contents/Info.plist",
            "persistence": {
                "configured": True,
                "loaded": True,
                "running": False,
                "enabled": True,
                "condition": False,
                "duplicate_label": False,
            },
            "executable": {
                "path": "/Applications/Good.app/Contents/MacOS/Good",
                "args": [],
                "exists": True,
                "sha256": "0123abcd",
            },
            "permissions": {
                "uid": 501,
                "gid": 20,
                "owner": "alice",
                "group": "staff",
                "mode": "-rwxr-xr-x",
                "octal": "0755",
                "world_writable": False,
                "owned_by_root": False,
                "size": 400,
            },
            "code_signing": {
                "signed": True,
                "status": "signed",
                "signer": "developer_id",
                "team_id": "ABCD1234",
                "signing_identifier": "com.example.good",
                "notarized": True,
                "authorities": ["Developer ID"],
                "error": None,
            },
            "launchd": {
                "run_at_load": True,
                "keep_alive": False,
                "on_demand": False,
                "limit_load_to_session_type": None,
                "start_interval": None,
            },
        },
    }


def _unsigned_obs() -> dict:
    obs = _benign_signed_app_obs()
    obs["observation_id"] = "obs-unsigned"
    obs["attributes"]["code_signing"] = {
        "signed": False,
        "status": "unsigned",
        "signer": None,
        "team_id": None,
        "signing_identifier": None,
        "notarized": False,
        "authorities": [],
        "error": None,
    }
    return obs


def _duplicate_label_obs() -> dict:
    obs = _benign_signed_app_obs()
    obs["observation_id"] = "obs-duplicate"
    obs["attributes"]["persistence"] = dict(
        obs["attributes"]["persistence"], duplicate_label=True
    )
    return obs


# ---------------------------------------------------------------------------
# Known-benign cases must produce NO findings (false-positive regression)
# ---------------------------------------------------------------------------


def test_known_benign_apple_persistence_item_produces_no_findings() -> None:
    """False-positive regression: a legitimate Apple LaunchDaemon is silent."""
    findings = DETECTOR.evaluate(_benign_apple_persistence_obs())
    assert findings == []


def test_known_benign_signed_app_produces_no_findings() -> None:
    """A signed, enabled app in /Applications is not flagged."""
    findings = DETECTOR.evaluate(_benign_signed_app_obs())
    assert findings == []


def test_known_benign_malware_observation_produces_no_findings() -> None:
    """A signed, non-YARA-matching executable produces no malware findings."""
    runner = DetectionRunner()
    if not runner.available:
        # Rule set unavailable on this host: degradation is recorded, not a finding.
        assert runner.load_error is not None
        return
    obs = Observation(
        observation_id="obs-benign-macho",
        module_id="malware_hunter",
        source="malware_hunter",
        timestamp="2026-01-01T00:00:00+00:00",
        object_type="file",
        object_identifier="/Applications/Good.app/Contents/MacOS/Good",
        attributes={
            "size": 8192,
            "executable_type": "macho_64",
            "is_symlink": False,
            "symlink_target": None,
            "is_bundle": True,
            "bundle_identifier": "com.example.good",
            "bundle_executable": "Good",
            "embedded_script": False,
            "oversized": False,
            "skipped": False,
            "signature": {
                "status": "signed",
                "team_id": "ABCD1234",
                "signing_identifier": "com.example.good",
                "authority": ["Apple"],
                "notarization": "accepted",
                "quarantine": False,
                "quarantine_agent": None,
                "quarantine_origin": None,
                "xprotect_match": False,
                "gatekeeper_assessment": None,
                "errors": [],
            },
            "yara_match": False,
            "yara_matches": [],
            "clamav_threat": None,
            "collection_errors": [],
        },
        evidence_reference=None,
    )
    findings, _warnings = runner.run([obs])
    assert findings == []


# ---------------------------------------------------------------------------
# Regression guards: detection still fires for the labeled regressions
# ---------------------------------------------------------------------------


def test_duplicate_launchd_label_regression_guard() -> None:
    """Duplicate launchd labels still produce MAC-PERSIST-006."""
    findings = DETECTOR.evaluate(_duplicate_label_obs())
    rule_ids = {f.rule_id for f in findings}
    assert "MAC-PERSIST-006" in rule_ids
    f = next(f for f in findings if f.rule_id == "MAC-PERSIST-006")
    assert f.severity == "LOW"


def test_unsigned_executable_regression_guard() -> None:
    """Unsigned executables are still classified (MAC-PERSIST-005)."""
    findings = DETECTOR.evaluate(_unsigned_obs())
    rule_ids = {f.rule_id for f in findings}
    assert "MAC-PERSIST-005" in rule_ids
    f = next(f for f in findings if f.rule_id == "MAC-PERSIST-005")
    assert f.severity == "MEDIUM"
