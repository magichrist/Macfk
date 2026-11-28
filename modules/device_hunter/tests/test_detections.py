"""Tests for DeviceHunter detections.

Synthetic observations only; nothing depends on the developer's live Mac.
"""

import jsonschema

from core.contracts.enums import Confidence, Severity
from modules.device_hunter.detections import run_detections


def _finding_schema():
    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    return json.loads((repo_root / "schemas" / "finding.schema.json").read_text())


def _usb_obs(
    name="SuperFast USB Drive",
    vendor_id="0x1234",
    product_id="0x5678",
    serial="SN123456",
    is_storage=True,
    observation_id="obs-usb",
):
    return {
        "observation_id": observation_id,
        "module_id": "device_hunter",
        "source": "usb_inventory",
        "timestamp": "2026-01-01T10:00:00+00:00",
        "object_type": "usb_device",
        "object_identifier": f"{vendor_id}:{product_id}",
        "attributes": {
            "name": name,
            "vendor_id": vendor_id,
            "product_id": product_id,
            "serial_number": serial,
            "is_storage": is_storage,
            "device_class": "0x08",
        },
        "evidence_reference": f"device_hunter:usb:{vendor_id}:{product_id}",
    }


def test_unknown_usb_storage_flagged() -> None:
    obs = _usb_obs(observation_id="obs-unknown-storage")
    findings = run_detections([obs])
    ids = [f.rule_id for f in findings]
    assert "MAC-DEV-UNKNOWN_USB_STORAGE" in ids, ids
    finding = next(f for f in findings if f.rule_id == "MAC-DEV-UNKNOWN_USB_STORAGE")
    assert finding.severity == Severity.MEDIUM
    assert finding.confidence == Confidence.MEDIUM
    assert finding.status == "new"
    assert finding.module_id == "device_hunter"
    assert finding.related_observations == ["obs-unknown-storage"]
    jsonschema.validate(finding.model_dump(), _finding_schema())


def test_known_good_usb_storage_not_flagged() -> None:
    obs = _usb_obs(
        vendor_id="0x05ac",
        product_id="0x1234",
        observation_id="obs-known-storage",
    )
    findings = run_detections([obs])
    ids = [f.rule_id for f in findings]
    assert "MAC-DEV-UNKNOWN_USB_STORAGE" not in ids, ids


def test_non_storage_usb_not_flagged() -> None:
    obs = _usb_obs(
        name="USB Keyboard",
        vendor_id="0x05ac",
        product_id="0x024f",
        is_storage=False,
        observation_id="obs-keyboard",
    )
    findings = run_detections([obs])
    assert findings == []


def test_known_good_by_serial_not_flagged() -> None:
    config = {"detection": {"known_good_storage_serials": ["APPLE-SN-001"]}}
    obs = _usb_obs(
        name="Apple USB Storage",
        vendor_id="0xffff",
        product_id="0xffff",
        serial="APPLE-SN-001",
        observation_id="obs-serial-known",
    )
    findings = run_detections([obs], config=config)
    ids = [f.rule_id for f in findings]
    assert "MAC-DEV-UNKNOWN_USB_STORAGE" not in ids, ids


def test_detection_disabled_via_config() -> None:
    config = {"detection": {"enabled": False}}
    obs = _usb_obs(observation_id="obs-disabled")
    assert run_detections([obs], config=config) == []


def test_empty_observations_no_findings() -> None:
    assert run_detections([]) == []
