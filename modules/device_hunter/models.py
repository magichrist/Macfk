"""Internal data models for DeviceHunter.

These are module-internal models used to carry collector output between the
collector, normalizer, and detection stages. They never replace the shared
contracts in ``core.contracts`` (Observation, Finding, ...).
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class UsbDevice(BaseModel):
    """One USB device discovered via USB inventory."""

    name: str = Field(..., description="Device name")
    vendor_id: str | None = Field(None, description="USB vendor ID")
    product_id: str | None = Field(None, description="USB product ID")
    vendor_name: str | None = Field(None, description="Vendor name")
    product_name: str | None = Field(None, description="Product name")
    serial_number: str | None = Field(None, description="Device serial number")
    speed: str | None = Field(None, description="Bus speed, e.g. 480 Mb/s")
    connected: bool = Field(False, description="Currently connected")
    address: str | None = Field(None, description="USB device address")
    is_storage: bool = Field(False, description="Appears to be a mass-storage device")
    device_class: str | None = Field(None, description="USB device class")


class StorageDevice(BaseModel):
    """One connected storage device."""

    device_node: str | None = Field(None, description="e.g. disk1, disk2s1")
    protocol: str | None = Field(None, description="e.g. USB, SATA, NVMe")
    size: str | None = Field(None, description="Human-readable capacity")
    removable: bool = Field(False, description="Removable/external storage")
    mount_point: str | None = Field(None, description="Current mount point")
    external: bool = Field(False, description="External disk")


class BluetoothDevice(BaseModel):
    """One Bluetooth device."""

    name: str | None = Field(None, description="Device name")
    address: str | None = Field(None, description="Bluetooth MAC address")
    connected: bool = Field(False, description="Currently connected")
    paired: bool = Field(False, description="Paired with this host")


class PairedDevice(BaseModel):
    """One paired mobile device (iPhone/iPad) from lockdown records."""

    name: str | None = Field(None, description="Device name")
    identifier: str | None = Field(None, description="UDID or pairing identifier")
    device_type: str | None = Field(None, description="iPhone, iPad, or other")
    last_connected: str | None = Field(None, description="Last connection timestamp")


class DeviceHunterOutcome(BaseModel):
    """Result of a DeviceHunter collection run."""

    usb_devices: list[UsbDevice] = Field(default_factory=list)
    storage_devices: list[StorageDevice] = Field(default_factory=list)
    bluetooth_devices: list[BluetoothDevice] = Field(default_factory=list)
    paired_devices: list[PairedDevice] = Field(default_factory=list)
    gaps: list = Field(default_factory=list)  # core.contracts.CollectionGap items
    errors: list[str] = Field(default_factory=list)
    tools_used: list[str] = Field(default_factory=list)
