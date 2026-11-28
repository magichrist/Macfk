"""Normalize raw DeviceHunter collection into shared observations."""

from __future__ import annotations

from datetime import UTC
from typing import Any
from uuid import uuid4

from core.contracts import Observation

from .models import (
    BluetoothDevice,
    DeviceHunterOutcome,
    PairedDevice,
    StorageDevice,
    UsbDevice,
)

MODULE_ID = "device_hunter"


def _new_id() -> str:
    return uuid4().hex


def _usb_observation(device: UsbDevice, module_id: str = MODULE_ID) -> dict[str, Any]:
    return {
        "observation_id": _new_id(),
        "module_id": module_id,
        "source": "usb_inventory",
        "timestamp": _utc_now_stub(),
        "object_type": "usb_device",
        "object_identifier": f"{device.vendor_id or 'unknown'}:{device.product_id or 'unknown'}:{device.address or device.name}",
        "attributes": {
            "name": device.name,
            "vendor_id": device.vendor_id,
            "product_id": device.product_id,
            "vendor_name": device.vendor_name,
            "product_name": device.product_name,
            "serial_number": device.serial_number,
            "speed": device.speed,
            "connected": device.connected,
            "address": device.address,
            "is_storage": device.is_storage,
            "device_class": device.device_class,
        },
        "evidence_reference": f"{module_id}:usb:{device.vendor_id or 'unknown'}:{device.product_id or 'unknown'}",
    }


def _storage_observation(
    device: StorageDevice, module_id: str = MODULE_ID
) -> dict[str, Any]:
    return {
        "observation_id": _new_id(),
        "module_id": module_id,
        "source": "storage_inventory",
        "timestamp": _utc_now_stub(),
        "object_type": "storage_device",
        "object_identifier": device.device_node
        or device.mount_point
        or "unknown_storage",
        "attributes": {
            "device_node": device.device_node,
            "protocol": device.protocol,
            "size": device.size,
            "removable": device.removable,
            "mount_point": device.mount_point,
            "external": device.external,
        },
        "evidence_reference": f"{module_id}:storage:{device.device_node or 'unknown'}",
    }


def _bluetooth_observation(
    device: BluetoothDevice, module_id: str = MODULE_ID
) -> dict[str, Any]:
    return {
        "observation_id": _new_id(),
        "module_id": module_id,
        "source": "bluetooth_inventory",
        "timestamp": _utc_now_stub(),
        "object_type": "bluetooth_device",
        "object_identifier": device.address or device.name or "unknown_bluetooth",
        "attributes": {
            "name": device.name,
            "address": device.address,
            "connected": device.connected,
            "paired": device.paired,
        },
        "evidence_reference": f"{module_id}:bluetooth:{device.address or 'unknown'}",
    }


def _paired_observation(
    device: PairedDevice, module_id: str = MODULE_ID
) -> dict[str, Any]:
    return {
        "observation_id": _new_id(),
        "module_id": module_id,
        "source": "pairing_inventory",
        "timestamp": _utc_now_stub(),
        "object_type": "paired_device",
        "object_identifier": device.identifier or device.name or "unknown_paired",
        "attributes": {
            "name": device.name,
            "identifier": device.identifier,
            "device_type": device.device_type,
            "last_connected": device.last_connected,
        },
        "evidence_reference": f"{module_id}:pairing:{device.identifier or 'unknown'}",
    }


def _utc_now_stub() -> str:
    from datetime import datetime

    return datetime.now(UTC).isoformat()


def normalize_outcome(
    outcome: DeviceHunterOutcome, module_id: str = MODULE_ID
) -> list[dict[str, Any]]:
    """Normalize a full :class:`DeviceHunterOutcome` into observation dicts."""
    observations: list[dict[str, Any]] = []
    for device in outcome.usb_devices:
        observations.append(_usb_observation(device, module_id=module_id))
    for device in outcome.storage_devices:
        observations.append(_storage_observation(device, module_id=module_id))
    for device in outcome.bluetooth_devices:
        observations.append(_bluetooth_observation(device, module_id=module_id))
    for device in outcome.paired_devices:
        observations.append(_paired_observation(device, module_id=module_id))
    return observations


def observation_to_model(observation: dict[str, Any]) -> Observation:
    return Observation(**observation)
