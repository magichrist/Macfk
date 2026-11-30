"""Read-only device collectors for DeviceHunter.

Collects a *snapshot* of peripheral and hardware state: USB inventory with
vendor/product IDs, storage and external disk inventory, Bluetooth and paired
device inventory, iPhone/iPad pairing where accessible, and devices on
DMA-capable buses (Thunderbolt, PCI, FireWire). Never blocks, ejects, or
otherwise modifies any device.

Collection supports a ``fixture_dir`` for synthetic, offline testing so nothing
depends on the developer's live Mac. All subprocess execution uses argument
arrays via the shared :func:`core.execution.subprocess_runner.run_command`
(timeouts, output caps, no shell=True).

IMPORTANT: parsers deliberately accept the real ``system_profiler -json``
shapes (``_items``, ``bsd_name``/``physical_drive``, ``device_connected``/
``device_not_connected``, lockdown plist keys) as well as the older simplified
fixture shapes. The original parsers only understood the simplified shape and
silently returned nothing on real macOS.
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from core.execution.subprocess_runner import SubprocessResult, run_command

from .models import (
    BluetoothDevice,
    DeviceHunterOutcome,
    HardwareComponent,
    PairedDevice,
    StorageDevice,
    UsbDevice,
)

_SYSTEM_PROFILER = "/usr/sbin/system_profiler"
_LOCKDOWN_DIR = os.path.expanduser("~/Library/Lockdown")
# Legacy location plus the modern root-owned pairing database. A missing
# directory is normal (no paired iOS device); an unreadable one is a gap.
_PAIRING_DIRS: list[Path] = [
    Path(_LOCKDOWN_DIR),
    Path("/var/db/lockdown"),
    Path("/private/var/db/lockdown"),
]

# Source name -> system_profiler data type.
DATA_TYPES: dict[str, str] = {
    "usb": "SPUSBDataType",
    "storage": "SPStorageDataType",
    "bluetooth": "SPBluetoothDataType",
    "thunderbolt": "SPThunderboltDataType",
    "pci": "SPPCIDataType",
    "firewire": "SPFireWireDataType",
}
DEFAULT_SOURCES: list[str] = [
    "usb",
    "storage",
    "bluetooth",
    "pairing",
    "thunderbolt",
    "pci",
    "firewire",
]

STORAGE_NAME_HINTS = (
    "disk",
    "drive",
    "flash",
    "storage",
    "ssd",
    "hdd",
    "sd card",
    "thumb",
    "pendrive",
    "memory stick",
)
_COMPONENT_TYPES = {
    "SPThunderboltDataType": "thunderbolt_device",
    "SPPCIDataType": "pci_device",
    "SPFireWireDataType": "firewire_device",
}
_HEX = re.compile(r"0x[0-9a-fA-F]+")
_PROFILER_TIMEOUT = 60.0
_MAX_OUTPUT = 2_000_000


# --------------------------------------------------------------------------- pure helpers (testable)


def _walk(value: Any, key: str | None = None) -> Iterator[tuple[str | None, Any]]:
    """Yield ``(parent_key, dict)`` for every dict in a nested JSON structure."""
    if isinstance(value, dict):
        yield key, value
        for child_key, child in value.items():
            yield from _walk(child, str(child_key))
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child, key)


def _hex_id(value: Any) -> str | None:
    """Normalize ``0x0781 (Vendor)`` / ``0x0781`` to ``0x0781``."""
    if value is None:
        return None
    text = str(value)
    match = _HEX.search(text)
    return match.group(0).lower() if match else (text or None)


def _parenthesized(value: Any) -> str | None:
    text = str(value or "")
    match = re.search(r"\(([^)]+)\)", text)
    return match.group(1).strip() if match else None


def _human_size(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, str):
        return value
    if not isinstance(value, (int, float)):
        return str(value)
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if size < 1024 or unit == "PB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return str(value)


def _speed(value: Any) -> str | None:
    mapping = {
        "speed_low": "1.5 Mb/s",
        "speed_full": "12 Mb/s",
        "speed_high": "480 Mb/s",
        "speed_super_speed": "SuperSpeed (5 Gb/s)",
        "speed_super_speed_plus": "SuperSpeed+ (10 Gb/s)",
    }
    if value is None:
        return None
    text = str(value)
    return mapping.get(text, text)


def _has_media_children(item: dict[str, Any]) -> bool:
    """True when a USB node contains a child disk/media entry."""
    for _key, child in _walk(item.get("_items") or []):
        if isinstance(child, dict) and any(
            k in child for k in ("bsd_name", "BSD Name", "media", "volume_uuid")
        ):
            return True
    return False


# --------------------------------------------------------------------------- pure parsers (testable)


def _usb_device_from_dict(
    data: dict[str, Any], storage_name_hints: tuple[str, ...] = STORAGE_NAME_HINTS
) -> UsbDevice:
    name = (
        data.get("name")
        or data.get("_name")
        or data.get("product_name")
        or "USB Device"
    )
    vid_raw = data.get("vendor_id") or data.get("idVendor")
    pid_raw = data.get("product_id") or data.get("idProduct")
    device_class = data.get("device_class") or data.get("bDeviceClass")
    explicit = data.get("is_storage")
    if isinstance(explicit, bool):
        is_storage = explicit
    else:
        is_storage = (
            str(device_class or "").lower().startswith("0x08")
            or any(hint in str(name).lower() for hint in storage_name_hints)
            or _has_media_children(data)
        )
    return UsbDevice(
        name=str(name),
        vendor_id=_hex_id(vid_raw),
        product_id=_hex_id(pid_raw),
        vendor_name=data.get("vendor_name")
        or data.get("manufacturer")
        or _parenthesized(vid_raw),
        product_name=data.get("product_name") or str(name),
        serial_number=data.get("serial_number"),
        speed=data.get("speed") or _speed(data.get("device_speed")),
        connected=bool(data.get("connected", True)),
        address=data.get("address") or data.get("location_id"),
        is_storage=is_storage,
        device_class=str(device_class) if device_class is not None else None,
        usb_version=data.get("usb_version"),
        extra=dict(data),
    )


def parse_usb_devices(
    raw: Any, storage_name_hints: list[str] | tuple[str, ...] | None = None
) -> list[UsbDevice]:
    """Parse USB devices from real or simplified ``system_profiler`` output.

    Pure function: feed it synthetic fixture data in tests.
    """
    hints = tuple(str(h).lower() for h in (storage_name_hints or STORAGE_NAME_HINTS))
    devices: list[UsbDevice] = []
    seen: set[tuple[Any, ...]] = set()
    for _key, item in _walk(raw):
        if not isinstance(item, dict):
            continue
        if not any(
            k in item
            for k in (
                "vendor_id",
                "idVendor",
                "product_id",
                "idProduct",
                "bcd_device",
                "usb_version",
                "manufacturer",
            )
        ):
            continue  # bus/controller metadata, not a device
        device = _usb_device_from_dict(item, storage_name_hints=hints)
        identity = (
            device.vendor_id,
            device.product_id,
            device.serial_number,
            device.address,
            device.name,
        )
        if identity in seen:
            continue
        seen.add(identity)
        devices.append(device)
    return devices


def parse_storage_devices(raw: Any) -> list[StorageDevice]:
    """Parse volumes from real or simplified ``SPStorageDataType`` output."""
    devices: list[StorageDevice] = []
    seen: set[str] = set()
    for _key, item in _walk(raw):
        if not isinstance(item, dict):
            continue
        physical = (
            item.get("physical_drive")
            if isinstance(item.get("physical_drive"), dict)
            else {}
        )
        node = item.get("device_node") or item.get("bsd_name") or item.get("BSD Name")
        if not node and not (item.get("mount_point") and physical):
            continue
        node = str(node or "unknown_storage")
        if node in seen:
            continue
        seen.add(node)

        internal_raw = physical.get("is_internal_disk")
        internal = None
        if internal_raw is not None:
            internal = str(internal_raw).lower() in ("yes", "true", "1")
        protocol = item.get("protocol") or physical.get("protocol")
        mount_point = str(item.get("mount_point") or "")
        external = item.get("external")
        if not isinstance(external, bool):
            external = (
                internal is False
                or mount_point.startswith("/Volumes/")
                or str(protocol or "").lower()
                in {"usb", "firewire", "thunderbolt", "sd card", "sdcard"}
            )
        removable = item.get("removable")
        if not isinstance(removable, bool):
            removable = bool(external)
        writable = item.get("writable")
        if isinstance(writable, str):
            writable = writable.lower() in ("yes", "true", "1")

        devices.append(
            StorageDevice(
                device_node=node,
                protocol=str(protocol) if protocol else None,
                size=item.get("size") or _human_size(item.get("size_in_bytes")),
                removable=removable,
                mount_point=mount_point or None,
                external=external,
                volume_name=item.get("_name") or item.get("volume_name"),
                file_system=item.get("file_system"),
                size_bytes=item.get("size_in_bytes")
                if isinstance(item.get("size_in_bytes"), int)
                else None,
                free_space_bytes=item.get("free_space_in_bytes")
                if isinstance(item.get("free_space_in_bytes"), int)
                else None,
                volume_uuid=item.get("volume_uuid"),
                device_name=physical.get("device_name"),
                media_name=physical.get("media_name"),
                medium_type=physical.get("medium_type"),
                smart_status=physical.get("smart_status"),
                internal=internal,
                writable=writable if isinstance(writable, bool) else None,
                extra=dict(item),
            )
        )
    return devices


def parse_bluetooth_devices(raw: Any) -> list[BluetoothDevice]:
    """Parse Bluetooth devices from real or simplified ``SPBluetoothDataType``.

    Real output groups devices under ``device_connected`` and
    ``device_not_connected`` as ``{name: {device_address: ...}}`` entries.
    """
    devices: list[BluetoothDevice] = []
    seen: set[tuple[Any, ...]] = set()
    processed: set[int] = set()

    def add(name: Any, details: dict[str, Any], connected: bool, paired: bool) -> None:
        if not isinstance(details, dict) or id(details) in processed:
            return
        processed.add(id(details))
        address = details.get("device_address") or details.get("address")
        device = BluetoothDevice(
            name=str(name or details.get("name") or details.get("_name") or "unknown"),
            address=str(address) if address else None,
            connected=connected,
            paired=paired,
            device_type=details.get("device_minorType") or details.get("device_type"),
            vendor_id=_hex_id(
                details.get("device_vendorID") or details.get("vendor_id")
            ),
            product_id=_hex_id(
                details.get("device_productID") or details.get("product_id")
            ),
            serial_number=details.get("device_serialNumber")
            or details.get("serial_number"),
            firmware_version=details.get("device_firmwareVersion"),
            extra=dict(details),
        )
        identity = (device.address, device.name)
        if identity in seen:
            return
        seen.add(identity)
        devices.append(device)

    for parent_key, item in _walk(raw):
        if not isinstance(item, dict) or id(item) in processed:
            continue
        if parent_key in ("device_connected", "device_not_connected"):
            is_connected = parent_key == "device_connected"
            if any(isinstance(v, dict) for v in item.values()):
                for name, details in item.items():
                    if isinstance(details, dict):
                        add(name, details, connected=is_connected, paired=True)
            elif item.get("device_address") or item.get("address"):
                add(
                    item.get("_name") or item.get("name") or item.get("device_name"),
                    item,
                    connected=is_connected,
                    paired=True,
                )
            processed.add(id(item))
            continue
        if (item.get("address") or item.get("device_address")) and (
            item.get("name") or item.get("_name") or item.get("device_name")
        ):
            # Legacy simplified shape.
            add(
                item.get("name") or item.get("_name") or item.get("device_name"),
                item,
                connected=bool(item.get("connected", False)),
                paired=bool(item.get("paired", True)),
            )
    return devices


def parse_pairing_records(raw: Any) -> list[PairedDevice]:
    """Parse lockdown pairing plists (real keys or simplified fixtures)."""
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict):
        if isinstance(raw.get("_items"), list):
            items = raw["_items"]
        elif all(isinstance(v, dict) for v in raw.values()):
            items = list(raw.values())
        else:
            items = [raw]
    else:
        items = []

    devices: list[PairedDevice] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("name") or item.get("DeviceName")
        identifier = item.get("identifier") or item.get("udid") or item.get("UniqueID")
        device_type = item.get("device_type") or item.get("ProductType")
        if not (name or identifier or device_type):
            continue
        key = str(identifier or name or device_type)
        if key in seen:
            continue
        seen.add(key)
        devices.append(
            PairedDevice(
                name=str(name) if name else None,
                identifier=str(identifier) if identifier else None,
                device_type=str(device_type) if device_type else None,
                last_connected=item.get("last_connected")
                or item.get("LastConnectedDate"),
                product_version=item.get("ProductVersion")
                or item.get("product_version"),
                extra={
                    k: v
                    for k, v in item.items()
                    if k in ("ProductVersion", "BuildVersion", "ProductType")
                },
            )
        )
    return devices


def parse_hardware_components(raw: Any, data_type: str) -> list[HardwareComponent]:
    """Collect devices on Thunderbolt / PCI / FireWire buses without dropping keys."""
    component_type = _COMPONENT_TYPES.get(data_type, "hardware_component")
    interesting = (
        "device_name_key",
        "vendor_name_key",
        "receptacle_status_key",
        "vendor_id",
        "device_id",
        "slot_name",
        "bsd_name",
        "product_name",
        "location_id",
    )
    components: list[HardwareComponent] = []
    seen: set[tuple[Any, ...]] = set()
    for _key, item in _walk(raw):
        if not isinstance(item, dict):
            continue
        name = item.get("_name") or item.get("name") or item.get("device_name_key")
        if not name or not any(k in item for k in interesting):
            continue
        identity = (str(name), json.dumps(item, sort_keys=True, default=str))
        if identity in seen:
            continue
        seen.add(identity)
        components.append(
            HardwareComponent(
                name=str(name), component_type=component_type, attributes=dict(item)
            )
        )
    return components


# --------------------------------------------------------------------------- live collection helpers


async def _run_profiler(
    data_types: list[str],
    *,
    executor=run_command,
    timeout: float = _PROFILER_TIMEOUT,
) -> tuple[Any | None, str | None, list[str], list[str]]:
    """Run one ``system_profiler`` invocation; return (raw, raw_text, tools, errors)."""
    tools = ["system_profiler"]
    result: SubprocessResult | None = None
    try:
        result = await _run(
            [_SYSTEM_PROFILER, "-json", *data_types],
            executor=executor,
            timeout=timeout,
        )
    except Exception as exc:  # failure isolation: never abort the whole module
        return (
            None,
            None,
            tools,
            [f"system_profiler invocation failed: {type(exc).__name__}: {exc}"],
        )
    if not result.succeeded:
        return (
            None,
            None,
            tools,
            [
                f"{','.join(data_types)} collection failed: {result.error or result.stderr}"
            ],
        )
    if result.output_truncated:
        return (
            None,
            None,
            tools,
            [
                f"{','.join(data_types)} output truncated; refusing to parse partial inventory"
            ],
        )
    try:
        raw = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        return (
            None,
            None,
            tools,
            [f"{','.join(data_types)} output was not valid JSON: {exc}"],
        )
    return raw, result.stdout, tools, []


async def _run(
    cmd: list[str], *, executor=run_command, timeout: float = _PROFILER_TIMEOUT
) -> SubprocessResult:
    return await executor(cmd, timeout=timeout, max_output=_MAX_OUTPUT)


def _gap_name(source: str) -> str:
    return "paired_device_inventory" if source == "pairing" else f"{source}_inventory"


def _snapshot_hash(raw_text: str) -> str:
    return hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()


async def _collect_pairing(
    *, fixture_dir: str | None = None
) -> tuple[list[dict[str, Any]], list[str], list[str], list[str]]:
    """Collect paired-device records from lockdown (fixture or live).

    Returns ``(records, tools_used, errors, gaps)``. A missing directory means
    "no paired devices" and is not a failure; an unreadable directory is a
    collection gap that requires Full Disk Access.
    """
    tools: list[str] = []
    errors: list[str] = []
    gaps: list[str] = []
    raw: Any = None

    if fixture_dir:
        path = Path(fixture_dir) / "pairing.json"
        tools.append("fixture:pairing.json")
        if not path.is_file():
            errors.append("pairing fixture unavailable: pairing.json")
            return [], tools, errors, [_gap_name("pairing")]
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            raw = json.loads(text)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"could not parse pairing fixture: {exc}")
            return [], tools, errors, [_gap_name("pairing")]
        return (raw if isinstance(raw, list) else [raw]), tools, errors, gaps

    tools.append("lockdown_dir")
    records: list[dict[str, Any]] = []
    accessible = False
    denied: list[str] = []
    for directory in _PAIRING_DIRS:
        try:
            with os.scandir(directory) as entries:
                paths = sorted(
                    Path(entry.path)
                    for entry in entries
                    if entry.name.endswith(".plist")
                )
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (PermissionError, OSError) as exc:
            denied.append(f"{directory}: {exc}")
            continue
        accessible = True
        for plist_path in paths:
            try:
                records.append(plistlib.loads(plist_path.read_bytes()))
            except (OSError, plistlib.InvalidFileException, ValueError) as exc:
                errors.append(f"could not read pairing record {plist_path.name}: {exc}")
                gaps.append(_gap_name("pairing"))
    if denied and (not accessible or errors):
        # Permission-restricted lockdown data is a collection gap with an FDA
        # requirement, not a module error; the gap already explains the cause.
        gaps.append(_gap_name("pairing"))
    return records, tools, errors, gaps


# --------------------------------------------------------------------------- public collection API


async def collect_devices(
    executor=run_command,
    *,
    fixture_dir: str | None = None,
    sources: list[str] | None = None,
    storage_name_hints: list[str] | tuple[str, ...] | None = None,
) -> DeviceHunterOutcome:
    """Collect device inventory and return a :class:`DeviceHunterOutcome`.

    Each source is collected independently: a failure in one does not abort the
    others. Live ``system_profiler`` data types are collected in a single
    invocation to keep overhead low, with a per-type fallback if the combined
    call fails. Failures are recorded as gaps/errors so the module reports
    PARTIAL instead of silent success.
    """
    sources = list(sources or DEFAULT_SOURCES)
    tools_used: list[str] = []
    errors: list[str] = []
    gaps: list[str] = []
    snapshots: dict[str, str] = {}

    profiler_sources = [s for s in sources if s in DATA_TYPES]
    raw_by_source: dict[str, Any] = {}

    if fixture_dir:
        for source in profiler_sources:
            path = Path(fixture_dir) / f"{source}.json"
            tools_used.append(f"fixture:{path.name}")
            if not path.is_file():
                errors.append(f"{source} fixture unavailable: {path}")
                gaps.append(_gap_name(source))
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
                raw_by_source[source] = json.loads(text)
                snapshots[f"{source}_inventory"] = _snapshot_hash(text)
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"could not parse {source} fixture: {exc}")
                gaps.append(_gap_name(source))
    elif profiler_sources:
        data_types = [DATA_TYPES[s] for s in profiler_sources]
        raw, text, tools, call_errors = await _run_profiler(
            data_types, executor=executor
        )
        tools_used.extend(tools)
        if raw is not None and isinstance(raw, dict):
            for source in profiler_sources:
                key = DATA_TYPES[source]
                payload = raw.get(key, [])
                raw_by_source[source] = payload
                # Hash this source's slice, not the whole combined response:
                # otherwise every source gets the same digest.
                snapshots[f"{source}_inventory"] = _snapshot_hash(
                    json.dumps({key: payload}, sort_keys=True, default=str)
                )
        else:
            errors.extend(call_errors)
            # Fallback: retry each data type separately so one unsupported or
            # truncated type cannot hide every other source.
            for source in profiler_sources:
                key = DATA_TYPES[source]
                payload, payload_text, _more_tools, more_errors = await _run_profiler(
                    [key], executor=executor
                )
                if payload is None:
                    errors.extend(more_errors)
                    gaps.append(_gap_name(source))
                    continue
                raw_by_source[source] = payload
                snapshots[f"{source}_inventory"] = _snapshot_hash(
                    payload_text
                    or json.dumps({key: payload}, sort_keys=True, default=str)
                )

    pairing_records: list[dict[str, Any]] = []
    if "pairing" in sources:
        (
            pairing_records,
            pairing_tools,
            pairing_errors,
            pairing_gaps,
        ) = await _collect_pairing(fixture_dir=fixture_dir)
        tools_used.extend(pairing_tools)
        errors.extend(pairing_errors)
        gaps.extend(pairing_gaps)
        if pairing_records:
            snapshots["paired_device_inventory"] = _snapshot_hash(
                json.dumps(pairing_records, sort_keys=True, default=str)
            )

    usb_devices: list[UsbDevice] = []
    storage_devices: list[StorageDevice] = []
    bluetooth_devices: list[BluetoothDevice] = []
    components: list[HardwareComponent] = []
    if "usb" in sources:
        usb_devices = parse_usb_devices(
            raw_by_source.get("usb", []), storage_name_hints=storage_name_hints
        )
    if "storage" in sources:
        storage_devices = parse_storage_devices(raw_by_source.get("storage", []))
    if "bluetooth" in sources:
        bluetooth_devices = parse_bluetooth_devices(raw_by_source.get("bluetooth", []))
    for source in ("thunderbolt", "pci", "firewire"):
        if source in sources:
            components.extend(
                parse_hardware_components(
                    raw_by_source.get(source, []), DATA_TYPES[source]
                )
            )

    return DeviceHunterOutcome(
        usb_devices=usb_devices,
        storage_devices=storage_devices,
        bluetooth_devices=bluetooth_devices,
        paired_devices=parse_pairing_records(pairing_records),
        hardware_components=components,
        snapshot_hashes=snapshots,
        gaps=gaps,
        errors=errors,
        tools_used=tools_used,
    )
