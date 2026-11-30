"""Normalize raw DeviceHunter collection into shared observations."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from core.contracts import Observation

from .models import (
    BluetoothDevice,
    DeviceHunterOutcome,
    HardwareComponent,
    PairedDevice,
    StorageDevice,
    UsbDevice,
)

MODULE_ID = "device_hunter"


def _utc_now_stub() -> str:
    return datetime.now(UTC).isoformat()


def _new_id(source: str, module_id: str, object_identifier: str) -> str:
    """Stable ID for the same device across runs, so findings correlate."""
    material = f"{module_id}:{source}:{object_identifier}".encode()
    return hashlib.sha256(material).hexdigest()[:32]


def _usb_observation(device: UsbDevice, module_id: str = MODULE_ID) -> dict[str, Any]:
    identifier = (
        f"{device.vendor_id or 'unknown'}:{device.product_id or 'unknown'}:"
        f"{device.address or device.name}"
    )
    return {
        "observation_id": _new_id("usb_inventory", module_id, identifier),
        "module_id": module_id,
        "source": "usb_inventory",
        "timestamp": _utc_now_stub(),
        "object_type": "usb_device",
        "object_identifier": identifier,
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
            "usb_version": device.usb_version,
            "raw_attributes": dict(device.extra),
        },
        "evidence_reference": f"{module_id}:usb:{device.vendor_id or 'unknown'}:{device.product_id or 'unknown'}",
    }


def _storage_observation(
    device: StorageDevice, module_id: str = MODULE_ID
) -> dict[str, Any]:
    identifier = device.device_node or device.mount_point or "unknown_storage"
    return {
        "observation_id": _new_id("storage_inventory", module_id, identifier),
        "module_id": module_id,
        "source": "storage_inventory",
        "timestamp": _utc_now_stub(),
        "object_type": "storage_device",
        "object_identifier": identifier,
        "attributes": {
            "device_node": device.device_node,
            "protocol": device.protocol,
            "size": device.size,
            "size_bytes": device.size_bytes,
            "free_space_bytes": device.free_space_bytes,
            "file_system": device.file_system,
            "volume_name": device.volume_name,
            "volume_uuid": device.volume_uuid,
            "device_name": device.device_name,
            "media_name": device.media_name,
            "medium_type": device.medium_type,
            "smart_status": device.smart_status,
            "internal": device.internal,
            "writable": device.writable,
            "removable": device.removable,
            "mount_point": device.mount_point,
            "external": device.external,
            "raw_attributes": dict(device.extra),
        },
        "evidence_reference": f"{module_id}:storage:{device.volume_uuid or identifier}",
    }


def _bluetooth_observation(
    device: BluetoothDevice, module_id: str = MODULE_ID
) -> dict[str, Any]:
    identifier = device.address or device.name or "unknown_bluetooth"
    return {
        "observation_id": _new_id("bluetooth_inventory", module_id, identifier),
        "module_id": module_id,
        "source": "bluetooth_inventory",
        "timestamp": _utc_now_stub(),
        "object_type": "bluetooth_device",
        "object_identifier": identifier,
        "attributes": {
            "name": device.name,
            "address": device.address,
            "connected": device.connected,
            "paired": device.paired,
            "device_type": device.device_type,
            "vendor_id": device.vendor_id,
            "product_id": device.product_id,
            "serial_number": device.serial_number,
            "firmware_version": device.firmware_version,
            "raw_attributes": dict(device.extra),
        },
        "evidence_reference": f"{module_id}:bluetooth:{identifier}",
    }


def _paired_observation(
    device: PairedDevice, module_id: str = MODULE_ID
) -> dict[str, Any]:
    identifier = device.identifier or device.name or "unknown_paired"
    return {
        "observation_id": _new_id("pairing_inventory", module_id, identifier),
        "module_id": module_id,
        "source": "pairing_inventory",
        "timestamp": _utc_now_stub(),
        "object_type": "paired_device",
        "object_identifier": identifier,
        "attributes": {
            "name": device.name,
            "identifier": device.identifier,
            "device_type": device.device_type,
            "last_connected": device.last_connected,
            "product_version": device.product_version,
            "raw_attributes": dict(device.extra),
        },
        "evidence_reference": f"{module_id}:pairing:{identifier}",
    }


def _hardware_observation(
    component: HardwareComponent, module_id: str = MODULE_ID
) -> dict[str, Any]:
    source = f"{component.component_type}_inventory"
    identifier = (
        str(component.attributes.get("device_name_key") or component.name)
        or component.name
    )
    return {
        "observation_id": _new_id(source, module_id, identifier),
        "module_id": module_id,
        "source": source,
        "timestamp": _utc_now_stub(),
        "object_type": component.component_type,
        "object_identifier": identifier,
        # Preserve every collected attribute: an unknown key must not be lost.
        "attributes": {
            "name": component.name,
            "raw_attributes": dict(component.attributes),
            **dict(component.attributes),
        },
        "evidence_reference": f"{module_id}:{component.component_type}:{identifier}",
    }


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
    for component in outcome.hardware_components:
        observations.append(_hardware_observation(component, module_id=module_id))
    return observations


def observation_to_model(observation: dict[str, Any]) -> Observation:
    return Observation(**observation)
