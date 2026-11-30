"""Internal data models for DeviceHunter.

These are module-internal models used to carry collector output between the
collector, normalizer, and detection stages. They never replace the shared
contracts in ``core.contracts`` (Observation, Finding, ...).

Field names mirror the real ``system_profiler -json`` / lockdown-plist keys so
that nothing collected is silently dropped; the legacy DeviceHunter names are
kept as the canonical fields for existing consumers.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class UsbDevice(BaseModel):
    """One USB device discovered via USB inventory."""

    name: str = Field(..., description="Device name")
    vendor_id: str | None = Field(None, description="USB vendor ID (normalized 0xNNNN)")
    product_id: str | None = Field(
        None, description="USB product ID (normalized 0xNNNN)"
    )
    vendor_name: str | None = Field(None, description="Vendor name")
    product_name: str | None = Field(None, description="Product name")
    serial_number: str | None = Field(None, description="Device serial number")
    speed: str | None = Field(None, description="Bus speed, e.g. 480 Mb/s")
    connected: bool = Field(False, description="Currently connected")
    address: str | None = Field(None, description="USB device address / location ID")
    is_storage: bool = Field(False, description="Appears to be a mass-storage device")
    device_class: str | None = Field(None, description="USB device class")
    usb_version: str | None = Field(None, description="Declared USB version")
    extra: dict[str, Any] = Field(
        default_factory=dict, description="All other collected device attributes"
    )


class StorageDevice(BaseModel):
    """One connected storage device / volume."""

    device_node: str | None = Field(None, description="e.g. disk1, disk2s1 (bsd_name)")
    protocol: str | None = Field(None, description="e.g. USB, SATA, NVMe, Apple Fabric")
    size: str | None = Field(None, description="Human-readable capacity")
    removable: bool = Field(False, description="Removable/external storage")
    mount_point: str | None = Field(None, description="Current mount point")
    external: bool = Field(False, description="External disk")
    volume_name: str | None = Field(None, description="Volume name (_name)")
    file_system: str | None = Field(None, description="e.g. APFS, exFAT")
    size_bytes: int | None = Field(
        None, description="size_in_bytes from system_profiler"
    )
    free_space_bytes: int | None = Field(None, description="free_space_in_bytes")
    volume_uuid: str | None = Field(None, description="Stable volume identifier")
    device_name: str | None = Field(None, description="physical_drive.device_name")
    media_name: str | None = Field(None, description="physical_drive.media_name")
    medium_type: str | None = Field(None, description="physical_drive.medium_type")
    smart_status: str | None = Field(None, description="physical_drive.smart_status")
    internal: bool | None = Field(None, description="physical_drive.is_internal_disk")
    writable: bool | None = Field(None, description="Whether the volume is writable")
    extra: dict[str, Any] = Field(
        default_factory=dict, description="All other collected volume attributes"
    )


class BluetoothDevice(BaseModel):
    """One Bluetooth device."""

    name: str | None = Field(None, description="Device name")
    address: str | None = Field(None, description="Bluetooth MAC address")
    connected: bool = Field(False, description="Currently connected")
    paired: bool = Field(False, description="Paired with this host")
    device_type: str | None = Field(None, description="device_minorType")
    vendor_id: str | None = Field(None, description="device_vendorID (normalized)")
    product_id: str | None = Field(None, description="device_productID (normalized)")
    serial_number: str | None = Field(None, description="device_serialNumber")
    firmware_version: str | None = Field(None, description="device_firmwareVersion")
    extra: dict[str, Any] = Field(
        default_factory=dict, description="All other collected device attributes"
    )


class PairedDevice(BaseModel):
    """One paired mobile device (iPhone/iPad) from lockdown records."""

    name: str | None = Field(None, description="Device name")
    identifier: str | None = Field(None, description="UDID or pairing identifier")
    device_type: str | None = Field(None, description="iPhone, iPad, or other")
    last_connected: str | None = Field(None, description="Last connection timestamp")
    product_version: str | None = Field(None, description="Device OS version")
    extra: dict[str, Any] = Field(
        default_factory=dict, description="Non-sensitive metadata"
    )


class HardwareComponent(BaseModel):
    """A device found on a DMA-capable or legacy bus (Thunderbolt/PCI/FireWire)."""

    name: str = Field(..., description="Component name")
    component_type: str = Field(
        ..., description="thunderbolt_device | pci_device | firewire_device"
    )
    attributes: dict[str, Any] = Field(
        default_factory=dict, description="All collected attributes for this component"
    )


class DeviceHunterOutcome(BaseModel):
    """Result of a DeviceHunter collection run."""

    usb_devices: list[UsbDevice] = Field(default_factory=list)
    storage_devices: list[StorageDevice] = Field(default_factory=list)
    bluetooth_devices: list[BluetoothDevice] = Field(default_factory=list)
    paired_devices: list[PairedDevice] = Field(default_factory=list)
    hardware_components: list[HardwareComponent] = Field(default_factory=list)
    # sha256 of the raw JSON captured per source, for integrity without writing files.
    snapshot_hashes: dict[str, str] = Field(default_factory=dict)
    gaps: list = Field(default_factory=list)  # core.contracts.CollectionGap items
    errors: list[str] = Field(default_factory=list)
    tools_used: list[str] = Field(default_factory=list)
