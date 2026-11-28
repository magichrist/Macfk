"""Read-only device collectors for DeviceHunter.

Collects a *snapshot* of peripheral and hardware state: USB inventory with
vendor/product IDs, storage and external disk inventory, Bluetooth and paired
device inventory, and iPhone/iPad pairing where accessible. Never blocks,
ejects, or otherwise modifies any device.

Collection supports a ``fixture_dir`` for synthetic, offline testing so nothing
depends on the developer's live Mac. All subprocess execution uses argument
arrays via the shared :func:`core.execution.subprocess_runner.run_command`
(timeouts, output caps, no shell=True).
"""

from __future__ import annotations

import json
import os
import plistlib
from pathlib import Path
from typing import Any

from core.execution.subprocess_runner import SubprocessResult, run_command

from .models import (
    BluetoothDevice,
    DeviceHunterOutcome,
    PairedDevice,
    StorageDevice,
    UsbDevice,
)

_SYSTEM_PROFILER = "/usr/sbin/system_profiler"
_LOCKDOWN_DIR = os.path.expanduser("~/Library/Lockdown")

_USB_DATA_TYPE = "SPUSBDataType"
_STORAGE_DATA_TYPE = "SPStorageDataType"
_BLUETOOTH_DATA_TYPE = "SPBluetoothDataType"


# --------------------------------------------------------------------------- pure parsers (testable)


def _usb_device_from_dict(data: dict[str, Any]) -> UsbDevice:
    name = (
        data.get("name")
        or data.get("_name")
        or data.get("product_name")
        or "USB Device"
    )
    return UsbDevice(
        name=str(name),
        vendor_id=data.get("vendor_id"),
        product_id=data.get("product_id"),
        vendor_name=data.get("vendor_name"),
        product_name=data.get("product_name"),
        serial_number=data.get("serial_number"),
        speed=data.get("speed"),
        connected=bool(data.get("connected", True)),
        address=data.get("address"),
        is_storage=bool(data.get("is_storage", False)),
        device_class=data.get("device_class"),
    )


def parse_usb_devices(raw: Any) -> list[UsbDevice]:
    """Parse USB devices from a flat list or nested ``system_profiler`` output.

    Pure function: feed it synthetic fixture data in tests.
    """
    devices: list[UsbDevice] = []

    def walk(item: Any) -> None:
        if isinstance(item, dict):
            # A device dict carries vendor_id and/or product_id.
            if "vendor_id" in item or "product_id" in item:
                devices.append(_usb_device_from_dict(item))
            # Recurse into nested children and any other dict/list values
            # (e.g. the top-level ``system_profiler`` wrapper).
            for value in item.values():
                if isinstance(value, (dict, list)):
                    walk(value)
        elif isinstance(item, list):
            for child in item:
                walk(child)

    walk(raw)
    return devices


def parse_storage_devices(raw: Any) -> list[StorageDevice]:
    """Parse storage devices from a flat list or nested ``system_profiler`` output."""
    devices: list[StorageDevice] = []

    def walk(item: Any) -> None:
        if isinstance(item, dict):
            if "device_node" in item or "_items" in item:
                devices.append(
                    StorageDevice(
                        device_node=item.get("device_node"),
                        protocol=item.get("protocol"),
                        size=item.get("size"),
                        removable=bool(item.get("removable", False)),
                        mount_point=item.get("mount_point"),
                        external=bool(item.get("external", False)),
                    )
                )
            for child in item.get("_items", []) or []:
                walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)

    walk(raw)
    return devices


def parse_bluetooth_devices(raw: Any) -> list[BluetoothDevice]:
    """Parse Bluetooth devices from a flat list or nested ``system_profiler`` output."""
    devices: list[BluetoothDevice] = []

    def walk(item: Any) -> None:
        if isinstance(item, dict):
            if "address" in item or "_items" in item:
                devices.append(
                    BluetoothDevice(
                        name=item.get("name"),
                        address=item.get("address"),
                        connected=bool(item.get("connected", False)),
                        paired=bool(item.get("paired", False)),
                    )
                )
            for child in item.get("_items", []) or []:
                walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)

    walk(raw)
    return devices


def parse_pairing_records(raw: Any) -> list[PairedDevice]:
    """Parse paired mobile-device records from a list of dicts.

    Pure function: feed it synthetic fixture data in tests.
    """
    devices: list[PairedDevice] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                devices.append(
                    PairedDevice(
                        name=item.get("name"),
                        identifier=item.get("identifier") or item.get("udid"),
                        device_type=item.get("device_type"),
                        last_connected=item.get("last_connected"),
                    )
                )
    elif isinstance(raw, dict):
        for item in raw.get("_items", []) or []:
            if isinstance(item, dict):
                devices.append(
                    PairedDevice(
                        name=item.get("name"),
                        identifier=item.get("identifier") or item.get("udid"),
                        device_type=item.get("device_type"),
                        last_connected=item.get("last_connected"),
                    )
                )
    return devices


# --------------------------------------------------------------------------- live collection helpers


def _flatten_system_profiler(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract device-like dicts from nested ``system_profiler -json`` output."""
    items: list[dict[str, Any]] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            if any(
                k in value
                for k in ("vendor_id", "product_id", "device_node", "address")
            ):
                items.append(value)
            for child in value.get("_items", []) or []:
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    if isinstance(data, dict):
        for value in data.values():
            walk(value)
    return items


async def _run(
    cmd: list[str], *, executor=run_command, timeout: float = 30.0
) -> SubprocessResult:
    return await executor(cmd, timeout=timeout, max_output=2_000_000)


async def _collect_system_profiler(
    data_type: str,
    *,
    executor=run_command,
    fixture_dir: str | None = None,
    fixture_file: str | None = None,
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Collect one ``system_profiler`` data type, from fixture or live."""
    tools_used: list[str] = []
    errors: list[str] = []
    raw: Any = None

    if fixture_dir:
        path = Path(fixture_dir) / (fixture_file or f"{data_type}.json")
        tools_used.append(f"fixture:{path.name}")
        if not path.is_file():
            errors.append(f"{data_type} fixture unavailable: {path}")
            return [], tools_used, errors
        try:
            raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"could not parse {data_type} fixture: {exc}")
            return [], tools_used, errors
    else:
        tools_used.append("system_profiler")
        result = await _run(
            [_SYSTEM_PROFILER, "-json", data_type],
            executor=executor,
            timeout=30.0,
        )
        if result.succeeded:
            try:
                raw = json.loads(result.stdout)
            except json.JSONDecodeError:
                errors.append(f"{data_type} output was not valid JSON")
                return [], tools_used, errors
        else:
            errors.append(
                f"{data_type} collection failed: {result.error or result.stderr}"
            )
            return [], tools_used, errors

    return (
        _flatten_system_profiler(raw) if isinstance(raw, dict) else raw,
        tools_used,
        errors,
    )


async def _collect_pairing(
    *,
    fixture_dir: str | None = None,
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Collect paired device records from lockdown (fixture or live)."""
    tools_used: list[str] = []
    errors: list[str] = []
    raw: Any = None

    if fixture_dir:
        path = Path(fixture_dir) / "pairing.json"
        tools_used.append("fixture:pairing.json")
        if not path.is_file():
            errors.append("pairing fixture unavailable: pairing.json")
            return [], tools_used, errors
        try:
            raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"could not parse pairing fixture: {exc}")
            return [], tools_used, errors
    else:
        tools_used.append("lockdown_dir")
        lockdown = Path(_LOCKDOWN_DIR)
        if not lockdown.is_dir():
            errors.append(f"lockdown directory not accessible: {_LOCKDOWN_DIR}")
            return [], tools_used, errors
        try:
            entries = []
            for plist_path in sorted(lockdown.glob("*.plist")):
                try:
                    with plist_path.open("rb") as handle:
                        entries.append(plistlib.load(handle))
                except OSError:
                    continue
            raw = entries
        except OSError as exc:
            errors.append(f"could not list lockdown directory: {exc}")
            return [], tools_used, errors

    return raw, tools_used, errors


# --------------------------------------------------------------------------- public collection API


async def collect_devices(
    executor=run_command,
    *,
    fixture_dir: str | None = None,
    sources: list[str] | None = None,
) -> DeviceHunterOutcome:
    """Collect device inventory and return a :class:`DeviceHunterOutcome`.

    Each source is collected independently: a failure in one does not abort the
    others. Failures are recorded as gaps/errors so the module reports PARTIAL
    instead of silent success.
    """
    sources = list(sources or ["usb", "storage", "bluetooth", "pairing"])
    tools_used: list[str] = []
    errors: list[str] = []
    gaps: list[str] = []

    usb_raw: list[dict[str, Any]] = []
    storage_raw: list[dict[str, Any]] = []
    bluetooth_raw: list[dict[str, Any]] = []
    pairing_raw: Any = None

    if "usb" in sources:
        raw, t, e = await _collect_system_profiler(
            _USB_DATA_TYPE,
            executor=executor,
            fixture_dir=fixture_dir,
            fixture_file="usb.json",
        )
        tools_used.extend(t)
        errors.extend(e)
        usb_raw = raw if isinstance(raw, list) else []
        if e:
            gaps.append("usb_inventory")

    if "storage" in sources:
        raw, t, e = await _collect_system_profiler(
            _STORAGE_DATA_TYPE,
            executor=executor,
            fixture_dir=fixture_dir,
            fixture_file="storage.json",
        )
        tools_used.extend(t)
        errors.extend(e)
        storage_raw = raw if isinstance(raw, list) else []
        if e:
            gaps.append("storage_inventory")

    if "bluetooth" in sources:
        raw, t, e = await _collect_system_profiler(
            _BLUETOOTH_DATA_TYPE,
            executor=executor,
            fixture_dir=fixture_dir,
            fixture_file="bluetooth.json",
        )
        tools_used.extend(t)
        errors.extend(e)
        bluetooth_raw = raw if isinstance(raw, list) else []
        if e:
            gaps.append("bluetooth_inventory")

    if "pairing" in sources:
        raw, t, e = await _collect_pairing(fixture_dir=fixture_dir)
        tools_used.extend(t)
        errors.extend(e)
        pairing_raw = raw
        if e:
            gaps.append("paired_device_inventory")

    return DeviceHunterOutcome(
        usb_devices=parse_usb_devices(usb_raw),
        storage_devices=parse_storage_devices(storage_raw),
        bluetooth_devices=parse_bluetooth_devices(bluetooth_raw),
        paired_devices=parse_pairing_records(pairing_raw),
        gaps=gaps,
        errors=errors,
        tools_used=tools_used,
    )
