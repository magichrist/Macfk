"""Tests for the broader DeviceHunter detection coverage.

Synthetic observations only; no live system data.
"""

import json
from pathlib import Path

import jsonschema

from core.contracts.enums import Severity
from modules.device_hunter.detections import run_detections


def _schema():
    repo_root = Path(__file__).resolve().parents[3]
    return json.loads((repo_root / "schemas" / "finding.schema.json").read_text())


def _obs(observation_id, object_type, source, identifier, attributes):
    return {
        "observation_id": observation_id,
        "module_id": "device_hunter",
        "source": source,
        "timestamp": "2026-01-01T10:00:00+00:00",
        "object_type": object_type,
        "object_identifier": identifier,
        "attributes": attributes,
        "evidence_reference": f"device_hunter:{object_type}:{identifier}",
    }


def _ids(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


def test_external_storage_flagged_and_baseline_suppresses() -> None:
    obs = _obs(
        "obs-ext",
        "storage_device",
        "storage_inventory",
        "disk4s1",
        {
            "device_node": "disk4s1",
            "external": True,
            "removable": True,
            "volume_uuid": "SYN-VOL-0002",
            "file_system": "exFAT",
            "mount_point": "/Volumes/External Backup",
        },
    )
    findings = run_detections([obs])
    found = _ids(findings, "MAC-DEV-EXTERNAL_STORAGE")
    assert len(found) == 1
    assert found[0].severity == Severity.LOW
    jsonschema.validate(found[0].model_dump(), _schema())
    suppressed = run_detections(
        [obs], config={"detection": {"known_good_external_storage": ["SYN-VOL-0002"]}}
    )
    assert _ids(suppressed, "MAC-DEV-EXTERNAL_STORAGE") == []


def test_unknown_bluetooth_flagged_and_baseline_suppresses() -> None:
    obs = _obs(
        "obs-bt",
        "bluetooth_device",
        "bluetooth_inventory",
        "AA:BB:CC:DD:EE:01",
        {
            "name": "Synthetic Keyboard",
            "address": "AA:BB:CC:DD:EE:01",
            "connected": True,
            "paired": True,
            "device_type": "Keyboard",
        },
    )
    findings = run_detections([obs])
    found = _ids(findings, "MAC-DEV-UNKNOWN_BLUETOOTH")
    assert len(found) == 1
    jsonschema.validate(found[0].model_dump(), _schema())
    suppressed = run_detections(
        [obs],
        config={"detection": {"known_good_bluetooth_devices": ["AA:BB:CC:DD:EE:01"]}},
    )
    assert _ids(suppressed, "MAC-DEV-UNKNOWN_BLUETOOTH") == []


def test_unexpected_thunderbolt_device_flagged() -> None:
    dock = _obs(
        "obs-tb",
        "thunderbolt_device",
        "thunderbolt_device_inventory",
        "Synthetic Thunderbolt Dock",
        {
            "name": "Synthetic Thunderbolt Dock",
            "receptacle_status_key": "receptacle_device_connected",
            "vendor_name_key": "Synthetic Dock Vendor",
        },
    )
    bus = _obs(
        "obs-tb-bus",
        "thunderbolt_device",
        "thunderbolt_device_inventory",
        "thunderboltusb4_bus_1",
        {
            "name": "thunderboltusb4_bus_1",
            "receptacle_status_key": "receptacle_no_devices_connected",
        },
    )
    findings = run_detections([dock, bus])
    found = _ids(findings, "MAC-DEV-UNEXPECTED_DMA_DEVICE")
    assert len(found) == 1, [f.rule_id for f in findings]
    assert found[0].severity == Severity.MEDIUM
    assert found[0].related_observations == ["obs-tb"]
    jsonschema.validate(found[0].model_dump(), _schema())
    suppressed = run_detections(
        [dock],
        config={
            "detection": {"known_good_hardware_devices": ["Synthetic Thunderbolt Dock"]}
        },
    )
    assert _ids(suppressed, "MAC-DEV-UNEXPECTED_DMA_DEVICE") == []


def test_thunderbolt_bus_without_connected_device_not_flagged() -> None:
    bus = _obs(
        "obs-tb-bus-only",
        "thunderbolt_device",
        "thunderbolt_device_inventory",
        "thunderboltusb4_bus_1",
        {
            "name": "thunderboltusb4_bus_1",
            "device_name_key": "Synthetic Mac",
            "vendor_name_key": "Synthetic Apple Inc.",
        },
    )
    idle = _obs(
        "obs-tb-idle",
        "thunderbolt_device",
        "thunderbolt_device_inventory",
        "receptacle_1",
        {
            "name": "receptacle_1",
            "receptacle_status_key": "receptacle_no_devices_connected",
        },
    )
    assert run_detections([bus, idle]) == []


def test_composite_hid_storage_usb_device_flagged() -> None:
    composite = _obs(
        "obs-composite",
        "usb_device",
        "usb_inventory",
        "0x046d:0xc52b",
        {
            "name": "Synthetic Keyboard with Storage",
            "vendor_id": "0x046d",
            "product_id": "0xc52b",
            "device_class": "0x03",
            "is_storage": True,
        },
    )
    plain_storage = _obs(
        "obs-plain",
        "usb_device",
        "usb_inventory",
        "0x0781:0x5581",
        {
            "name": "Synthetic USB Drive",
            "vendor_id": "0x0781",
            "product_id": "0x5581",
            "device_class": "0x08",
            "is_storage": True,
        },
    )
    findings = run_detections(
        [composite, plain_storage],
        config={
            "detection": {"known_good_usb_devices": ["0x046d:0xc52b", "0x0781:0x5581"]}
        },
    )
    found = _ids(findings, "MAC-DEV-COMPOSITE_USB_DEVICE")
    assert len(found) == 1, [f.rule_id for f in findings]
    assert found[0].severity == Severity.HIGH
    jsonschema.validate(found[0].model_dump(), _schema())


def test_paired_device_flagged_when_enabled_and_baseline_suppresses() -> None:
    obs = _obs(
        "obs-pair",
        "paired_device",
        "pairing_inventory",
        "SYN-UDID-0001",
        {
            "name": "Synthetic iPhone",
            "identifier": "SYN-UDID-0001",
            "device_type": "iPhone15,2",
        },
    )
    findings = run_detections([obs], config={"detection": {"flag_new_devices": True}})
    found = _ids(findings, "MAC-DEV-PAIRED_DEVICE")
    assert len(found) == 1
    jsonschema.validate(found[0].model_dump(), _schema())
    suppressed = run_detections(
        [obs],
        config={
            "detection": {
                "flag_new_devices": True,
                "known_good_paired_devices": ["SYN-UDID-0001"],
            }
        },
    )
    assert _ids(suppressed, "MAC-DEV-PAIRED_DEVICE") == []
