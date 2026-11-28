"""Tests for DeviceHunter collectors.

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import asyncio
import json
import sys
from pathlib import Path

import pytest

from modules.device_hunter.collector import (
    collect_devices,
    parse_bluetooth_devices,
    parse_pairing_records,
    parse_storage_devices,
    parse_usb_devices,
)
from modules.device_hunter.models import DeviceHunterOutcome

FIXTURES = Path(__file__).parent / "fixtures"


def _run(coro):
    return asyncio.run(coro)


# --------------------------------------------------------------------------- pure parsers


def test_parse_usb_devices_flat_list() -> None:
    raw = [
        {
            "name": "Drive",
            "vendor_id": "0x1234",
            "product_id": "0x5678",
            "is_storage": True,
        },
        {
            "name": "Keyboard",
            "vendor_id": "0x05ac",
            "product_id": "0x024f",
            "is_storage": False,
        },
    ]
    devices = parse_usb_devices(raw)
    assert len(devices) == 2
    assert devices[0].name == "Drive"
    assert devices[0].vendor_id == "0x1234"
    assert devices[0].is_storage is True
    assert devices[1].is_storage is False


def test_parse_usb_devices_nested_system_profiler() -> None:
    """Nested ``system_profiler -json`` style output with ``_items`` children."""
    raw = {
        "SPUSBDataType": [
            {
                "name": "Hub",
                "vendor_id": "0x05ac",
                "product_id": "0x8406",
                "_items": [
                    {
                        "name": "Drive",
                        "vendor_id": "0x1234",
                        "product_id": "0x5678",
                        "is_storage": True,
                    }
                ],
            }
        ]
    }
    devices = parse_usb_devices(raw)
    names = [d.name for d in devices]
    assert "Hub" in names
    assert "Drive" in names
    storage = [d for d in devices if d.is_storage]
    assert len(storage) == 1


def test_parse_storage_devices() -> None:
    raw = [
        {
            "device_node": "disk0",
            "protocol": "NVMe",
            "size": "500 GB",
            "external": False,
        },
        {"device_node": "disk2s1", "protocol": "USB", "size": "1 TB", "external": True},
    ]
    devices = parse_storage_devices(raw)
    assert len(devices) == 2
    assert devices[0].device_node == "disk0"
    assert devices[1].external is True


def test_parse_bluetooth_devices() -> None:
    raw = [
        {
            "name": "Trackpad",
            "address": "00-11-22-33-44-55",
            "connected": True,
            "paired": True,
        },
        {
            "name": "Headset",
            "address": "AA-BB-CC-DD-EE-FF",
            "connected": False,
            "paired": True,
        },
    ]
    devices = parse_bluetooth_devices(raw)
    assert len(devices) == 2
    assert devices[0].connected is True
    assert devices[1].connected is False


def test_parse_pairing_records() -> None:
    raw = [
        {"name": "Alice's iPhone", "identifier": "UDID-123", "device_type": "iPhone"},
    ]
    devices = parse_pairing_records(raw)
    assert len(devices) == 1
    assert devices[0].name == "Alice's iPhone"
    assert devices[0].device_type == "iPhone"


# --------------------------------------------------------------------------- collect_devices with fixtures


def test_collect_devices_fixture_all_sources() -> None:
    outcome = _run(collect_devices(fixture_dir=str(FIXTURES)))
    assert isinstance(outcome, DeviceHunterOutcome)
    # 4 USB devices from usb.json
    assert len(outcome.usb_devices) == 4, len(outcome.usb_devices)
    assert len(outcome.storage_devices) == 2
    assert len(outcome.bluetooth_devices) == 2
    assert len(outcome.paired_devices) == 1
    assert outcome.errors == []
    assert "fixture:usb.json" in outcome.tools_used


def test_collect_devices_subset_sources() -> None:
    outcome = _run(collect_devices(fixture_dir=str(FIXTURES), sources=["usb"]))
    assert len(outcome.usb_devices) == 4
    assert len(outcome.storage_devices) == 0
    assert len(outcome.bluetooth_devices) == 0


def test_collect_devices_missing_usb_fixture_gap() -> None:
    outcome = _run(collect_devices(fixture_dir=str(FIXTURES / "nonexistent")))
    assert outcome.usb_devices == []
    assert "usb_inventory" in outcome.gaps
    assert len(outcome.errors) >= 1
    assert "fixture unavailable" in outcome.errors[0]


def test_collect_devices_live_uses_injected_executor() -> None:
    """Live collection must route through the injected executor (mockable)."""
    usb_payload = json.dumps(
        {
            "SPUSBDataType": [
                {
                    "name": "Drive",
                    "vendor_id": "0x1234",
                    "product_id": "0x5678",
                    "is_storage": True,
                }
            ]
        }
    )

    async def _mock_executor(cmd, *, timeout=30.0, max_output=2_000_000):
        from core.execution.subprocess_runner import SubprocessResult

        return SubprocessResult(
            command=cmd,
            exit_code=0,
            stdout=usb_payload,
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        )

    outcome = _run(collect_devices(executor=_mock_executor, sources=["usb"]))
    assert len(outcome.usb_devices) == 1
    assert outcome.usb_devices[0].name == "Drive"
    assert outcome.usb_devices[0].is_storage is True
    assert "system_profiler" in outcome.tools_used


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
