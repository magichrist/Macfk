"""Regression tests using synthetic fixtures that mirror REAL macOS output.

The original fixtures used an invented JSON shape, so the parsers passed tests
while returning nothing on a live Mac. Every fixture here follows the actual
`system_profiler -json` / lockdown-plist structure. No live data is used.
"""

import asyncio
import json
from pathlib import Path

from core.execution.subprocess_runner import SubprocessResult
from modules.device_hunter import collector
from modules.device_hunter.collector import (
    collect_devices,
    parse_bluetooth_devices,
    parse_hardware_components,
    parse_pairing_records,
    parse_storage_devices,
    parse_usb_devices,
)

FIXTURES = Path(__file__).parent / "fixtures" / "realistic"


def _run(coro):
    return asyncio.run(coro)


def _fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- parsers: real shapes


def test_parse_real_usb_tree_finds_nested_devices() -> None:
    devices = parse_usb_devices(_fixture("usb.json"))
    names = {d.name for d in devices}
    assert names == {
        "USB 3.1 Hub",
        "Synthetic USB Drive",
        "Synthetic Keyboard",
    }, names
    drive = next(d for d in devices if d.name == "Synthetic USB Drive")
    assert drive.vendor_id == "0x0781", drive.vendor_id
    assert drive.product_id == "0x5581"
    assert drive.serial_number == "SYN-STICK-0001"
    assert drive.is_storage is True  # derived from nested media, not an explicit flag
    keyboard = next(d for d in devices if d.name == "Synthetic Keyboard")
    assert keyboard.is_storage is False


def test_parse_real_storage_uses_bsd_name_and_physical_drive() -> None:
    devices = parse_storage_devices(_fixture("storage.json"))
    assert len(devices) == 2
    internal, external = devices
    assert internal.device_node == "disk3s1s1"
    assert internal.device_node != ""
    assert internal.external is False
    assert external.device_node == "disk4s1"
    assert external.mount_point == "/Volumes/External Backup"
    assert external.external is True
    assert external.removable is True
    assert external.size_bytes == 100_000_000_000
    assert external.file_system == "exFAT"
    assert external.smart_status == "Verified"


def test_parse_real_bluetooth_connection_lists() -> None:
    devices = parse_bluetooth_devices(_fixture("bluetooth.json"))
    assert len(devices) == 2
    connected = {d.name: d for d in devices}
    assert connected["Synthetic Keyboard"].connected is True
    assert connected["Synthetic Keyboard"].paired is True
    assert connected["Synthetic Keyboard"].address == "AA:BB:CC:DD:EE:01"
    assert connected["Synthetic Keyboard"].device_type == "Keyboard"
    assert connected["Synthetic Headset"].connected is False
    assert connected["Synthetic Headset"].serial_number == "SYN-BT-0002"


def test_parse_real_lockdown_plist_records() -> None:
    devices = parse_pairing_records(_fixture("pairing.json"))
    assert len(devices) == 1
    assert devices[0].name == "Synthetic iPhone"
    assert devices[0].identifier == "SYN-UDID-0001"
    assert devices[0].device_type == "iPhone15,2"


def test_parse_real_thunderbolt_receptacles() -> None:
    components = parse_hardware_components(
        _fixture("thunderbolt.json"), "SPThunderboltDataType"
    )
    dock = [c for c in components if "Thunderbolt Dock" in c.name]
    assert dock, [c.name for c in components]
    assert dock[0].component_type == "thunderbolt_device"
    assert dock[0].attributes.get("vendor_name_key") == "Synthetic Dock Vendor"


# --------------------------------------------------------------------------- collection end-to-end


def test_collect_devices_from_realistic_fixtures() -> None:
    outcome = _run(collect_devices(fixture_dir=str(FIXTURES)))
    assert len(outcome.usb_devices) == 3
    assert len(outcome.storage_devices) == 2
    assert len(outcome.bluetooth_devices) == 2
    assert len(outcome.paired_devices) == 1
    assert len(outcome.hardware_components) >= 3
    assert outcome.errors == []
    assert outcome.gaps == []
    assert outcome.snapshot_hashes, "raw snapshots must be hashed for integrity"


def test_live_collection_uses_one_system_profiler_call() -> None:
    payload = (
        _fixture("usb.json")
        | _fixture("storage.json")
        | _fixture("bluetooth.json")
        | _fixture("thunderbolt.json")
        | _fixture("pci.json")
        | _fixture("firewire.json")
    )
    commands: list[list[str]] = []

    async def executor(cmd, *, timeout=30.0, max_output=2_000_000):
        commands.append(cmd)
        return SubprocessResult(
            command=cmd,
            exit_code=0,
            stdout=json.dumps(payload),
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        )

    outcome = _run(
        collect_devices(
            executor=executor,
            sources=[
                "usb",
                "storage",
                "bluetooth",
                "thunderbolt",
                "pci",
                "firewire",
            ],
        )
    )
    sp_calls = [cmd for cmd in commands if "system_profiler" in " ".join(cmd)]
    assert len(sp_calls) == 1, sp_calls
    assert all(
        t in sp_calls[0]
        for t in (
            "SPUSBDataType",
            "SPStorageDataType",
            "SPBluetoothDataType",
            "SPThunderboltDataType",
            "SPPCIDataType",
            "SPFireWireDataType",
        )
    )
    assert len(outcome.usb_devices) == 3
    assert len(outcome.storage_devices) == 2
    assert len(outcome.bluetooth_devices) == 2
    hashes = list(outcome.snapshot_hashes.values())
    assert len(set(hashes)) == len(hashes), "each source needs its own snapshot hash"


def test_combined_call_failure_falls_back_to_per_type() -> None:
    payloads = {
        "SPUSBDataType": _fixture("usb.json"),
        "SPStorageDataType": _fixture("storage.json"),
        "SPBluetoothDataType": _fixture("bluetooth.json"),
    }
    commands: list[list[str]] = []

    async def executor(cmd, *, timeout=30.0, max_output=2_000_000):
        commands.append(cmd)
        data_types = [a for a in cmd if a.startswith("SP") and a.endswith("DataType")]
        if len(data_types) > 1:
            return SubprocessResult(
                command=cmd,
                exit_code=1,
                stdout="",
                stderr="combined failed",
                timed_out=False,
                output_truncated=False,
                duration_seconds=0.1,
                error="combined failed",
            )
        return SubprocessResult(
            command=cmd,
            exit_code=0,
            stdout=json.dumps(payloads.get(data_types[0], {}) if data_types else {}),
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        )

    outcome = _run(
        collect_devices(executor=executor, sources=["usb", "storage", "bluetooth"])
    )
    assert len(outcome.usb_devices) == 3
    assert len(outcome.storage_devices) == 2
    assert len(outcome.bluetooth_devices) == 2
    assert any("combined" in err for err in outcome.errors), outcome.errors
    assert len(commands) == 4, commands  # 1 combined + 3 fallbacks


def test_missing_pairing_dir_is_not_a_gap(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(collector, "_PAIRING_DIRS", [tmp_path / "absent"])
    outcome = _run(collect_devices(sources=["pairing"]))
    assert outcome.paired_devices == []
    assert outcome.gaps == []
    assert outcome.errors == []


def test_unreadable_pairing_dir_is_a_gap(monkeypatch, tmp_path) -> None:
    restricted = tmp_path / "lockdown"
    restricted.mkdir()
    monkeypatch.setattr(collector, "_PAIRING_DIRS", [restricted])

    real_scandir = collector.os.scandir

    def fake_scandir(path):
        if str(path) == str(restricted):
            raise PermissionError("Operation not permitted")
        return real_scandir(path)

    monkeypatch.setattr(collector.os, "scandir", fake_scandir)
    outcome = _run(collect_devices(sources=["pairing"]))
    assert "paired_device_inventory" in outcome.gaps
    # Permission restrictions are reported as a gap (with FDA requirement),
    # not as a module error that duplicates the gap.
    assert not any("permission" in err.lower() for err in outcome.errors)
