"""Tests for DeviceHunter normalization."""

import jsonschema

from core.contracts import Observation
from modules.device_hunter.models import (
    BluetoothDevice,
    DeviceHunterOutcome,
    HardwareComponent,
    PairedDevice,
    StorageDevice,
    UsbDevice,
)
from modules.device_hunter.normalizer import (
    normalize_outcome,
    observation_to_model,
)


def _schema(name):
    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    return json.loads((repo_root / "schemas" / name).read_text())


def _usb(**overrides) -> UsbDevice:
    data = {
        "name": "SuperFast USB Drive",
        "vendor_id": "0x1234",
        "product_id": "0x5678",
        "vendor_name": "Generic Vendor",
        "product_name": "USB Mass Storage",
        "serial_number": "SN123456",
        "is_storage": True,
    }
    data.update(overrides)
    return UsbDevice(**data)


def test_normalize_usb_device() -> None:
    obs = normalize_outcome(DeviceHunterOutcome(usb_devices=[_usb()]))
    assert len(obs) == 1
    assert obs[0]["object_type"] == "usb_device"
    assert obs[0]["module_id"] == "device_hunter"
    assert obs[0]["attributes"]["is_storage"] is True
    assert obs[0]["attributes"]["vendor_id"] == "0x1234"
    assert obs[0]["attributes"]["product_id"] == "0x5678"
    assert obs[0]["evidence_reference"] is not None


def test_normalize_outcome_all_device_types() -> None:
    outcome = DeviceHunterOutcome(
        usb_devices=[_usb()],
        storage_devices=[
            StorageDevice(
                device_node="disk2s1", protocol="USB", size="1 TB", external=True
            )
        ],
        bluetooth_devices=[
            BluetoothDevice(
                name="Trackpad", address="00-11-22", connected=True, paired=True
            )
        ],
        paired_devices=[
            PairedDevice(name="iPhone", identifier="UDID-1", device_type="iPhone")
        ],
    )
    observations = normalize_outcome(outcome)
    types = [o["object_type"] for o in observations]
    assert "usb_device" in types
    assert "storage_device" in types
    assert "bluetooth_device" in types
    assert "paired_device" in types
    assert len(observations) == 4


def test_observation_to_model_validates() -> None:
    obs = normalize_outcome(DeviceHunterOutcome(usb_devices=[_usb()]))[0]
    model = observation_to_model(obs)
    assert isinstance(model, Observation)
    assert model.object_type == "usb_device"

    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    schema = json.loads((repo_root / "schemas" / "observation.schema.json").read_text())
    jsonschema.validate(model.model_dump(), schema)


def test_normalize_custom_module_id() -> None:
    obs = normalize_outcome(
        DeviceHunterOutcome(usb_devices=[_usb()]), module_id="test_hunter"
    )
    assert obs[0]["module_id"] == "test_hunter"


def test_normalize_preserves_real_storage_and_bluetooth_fields() -> None:
    outcome = DeviceHunterOutcome(
        storage_devices=[
            StorageDevice(
                device_node="disk4s1",
                mount_point="/Volumes/External Backup",
                external=True,
                size_bytes=100_000_000_000,
                file_system="exFAT",
                volume_uuid="SYN-VOL-0002",
                smart_status="Verified",
                extra={"bsd_name": "disk4s1", "file_system": "exFAT"},
            )
        ],
        bluetooth_devices=[
            BluetoothDevice(
                name="Synthetic Keyboard",
                address="AA:BB:CC:DD:EE:01",
                connected=True,
                paired=True,
                device_type="Keyboard",
                vendor_id="0x000e",
            )
        ],
    )
    observations = normalize_outcome(outcome)
    storage, bluetooth = observations
    assert storage["attributes"]["size_bytes"] == 100_000_000_000
    assert storage["attributes"]["file_system"] == "exFAT"
    assert storage["attributes"]["volume_uuid"] == "SYN-VOL-0002"
    assert storage["attributes"]["smart_status"] == "Verified"
    assert bluetooth["attributes"]["device_type"] == "Keyboard"
    assert bluetooth["attributes"]["vendor_id"] == "0x000e"
    # Raw collected fields must survive normalization for later pivots.
    assert "raw_attributes" in bluetooth["attributes"]
    assert storage["attributes"]["raw_attributes"]["bsd_name"] == "disk4s1"


def test_normalize_hardware_components() -> None:
    outcome = DeviceHunterOutcome(
        hardware_components=[
            HardwareComponent(
                name="Synthetic Thunderbolt Dock",
                component_type="thunderbolt_device",
                attributes={"vendor_name_key": "Synthetic Dock Vendor"},
            )
        ]
    )
    observations = normalize_outcome(outcome)
    assert len(observations) == 1
    assert observations[0]["object_type"] == "thunderbolt_device"
    assert observations[0]["attributes"]["vendor_name_key"] == "Synthetic Dock Vendor"
    jsonschema.validate(
        observation_to_model(observations[0]).model_dump(),
        _schema("observation.schema.json"),
    )


def test_observation_ids_are_deterministic() -> None:
    outcome = DeviceHunterOutcome(usb_devices=[_usb()])
    first = normalize_outcome(outcome)
    second = normalize_outcome(outcome)
    assert [o["observation_id"] for o in first] == [o["observation_id"] for o in second]
