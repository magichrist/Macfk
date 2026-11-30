# DeviceHunter — Peripheral and Hardware Security Inspection

Read-only snapshot inspection of macOS peripherals and connected hardware.
DeviceHunter inventories USB devices (with vendor and product IDs), storage and
external disks, Bluetooth devices, paired devices, iPhone/iPad pairing records,
and devices on DMA-capable buses (Thunderbolt, PCI, FireWire).

## Purpose

Establish what hardware is attached to a Mac and flag unexpected or unknown
peripherals for investigation. DeviceHunter is strictly read-only: it never
blocks, ejects, disables, or otherwise modifies any peripheral. It never makes
an authorization decision.

## Collection sources (read-only, snapshot)

| Source | Tool / location | What it captures |
|--------|-----------------|------------------|
| USB | `system_profiler -json SPUSBDataType` | USB device tree: `_name`, vendor/product ID, serial, speed, USB version, location ID; storage classified from mass-storage class, name hints, or child disk/media entries |
| Storage | `system_profiler -json SPStorageDataType` | Volumes: `bsd_name`, protocol, size/free bytes, file system, mount point, volume UUID, and `physical_drive` details (SMART status, medium type, internal/external) |
| Bluetooth | `system_profiler -json SPBluetoothDataType` | `device_connected` / `device_not_connected` entries with address, type, vendor/product ID, serial, firmware |
| Pairing | `~/Library/Lockdown`, `/var/db/lockdown` | iPhone/iPad lockdown plists (DeviceName, UniqueID, ProductType) where accessible |
| Thunderbolt | `system_profiler -json SPThunderboltDataType` | Bus/receptacle state, attached device name and vendor |
| PCI | `system_profiler -json SPPCIDataType` | PCI/PCIe devices with vendor and device IDs, slot |
| FireWire | `system_profiler -json SPFireWireDataType` | Legacy FireWire devices |

The live `system_profiler` data types are collected in **one** invocation to
keep overhead low. If that combined call fails or is truncated, each type is
retried individually so one bad source cannot hide the others; output past the
capture cap is discarded rather than parsed as a partial inventory.

Each source is collected independently. If one source is unavailable, the
others still run and the failure is reported as a collection gap. A missing
pairing directory means "no paired devices" and is **not** a failure; an
unreadable one (permission restricted) is a gap with the needed permission.

## Important limitation — snapshot, not continuous monitoring

Device enumeration is a point-in-time snapshot. It does not observe
connection/disconnection events in real time and cannot see a device that was
attached and removed between runs.

## Permissions

- Root: optional. Some device inventory and lockdown pairing records require
  elevated access; when unavailable, collection is reported as a gap and the
  module returns `PARTIAL`.
- Full Disk Access: optional, needed to read `/var/db/lockdown` on most hosts.
- No permission is ever requested at runtime and no system setting is changed.

## No automatic remediation

DeviceHunter never blocks, ejects, disables, or otherwise modifies a peripheral.
Unknown-device findings are informational only.

## Configuration

See `config.yaml`. Tunable values include known-good USB devices
(`vendor_id:product_id`), storage serials, external disks, Bluetooth addresses,
paired-device UDIDs, DMA peripherals, storage name hints, and detection flags.
The `collection.sources` list controls which sources run; callers can override
it with the `sources` module option. `flag_new_devices`,
`flag_unknown_bluetooth`, and DMA detection are enabled by default — baseline
entries suppress known hardware rather than disabling coverage.

## Detections

| Rule | What it flags | Severity |
|------|---------------|----------|
| `MAC-DEV-UNKNOWN_USB_STORAGE` | USB mass storage outside the known-good baseline | MEDIUM |
| `MAC-DEV-COMPOSITE_USB_DEVICE` | USB device presenting both HID and mass storage (BadUSB pattern) | HIGH |
| `MAC-DEV-EXTERNAL_STORAGE` | External/removable volume outside the known-good baseline | LOW |
| `MAC-DEV-UNKNOWN_BLUETOOTH` | Paired/connected Bluetooth device outside the baseline | LOW |
| `MAC-DEV-PAIRED_DEVICE` | Paired iOS device outside the baseline | INFO |
| `MAC-DEV-UNEXPECTED_DMA_DEVICE` | Device attached to Thunderbolt/FireWire outside the baseline | MEDIUM |

An empty Thunderbolt receptacle or a bus controller is not reported as a
peripheral. All findings cite the observation that triggered them and carry an
`evidence_reference`; SHA-256 digests of each raw source snapshot are recorded
in `statistics.snapshot_hashes` for integrity without writing artifacts.

## Sample output / tests

See `sample_output/` for a synthetic result. All test fixtures are synthetic
and mirror the real `system_profiler -json` and lockdown-plist shapes; nothing
depends on the developer's Mac. The regression suite includes the exact bug
where an invented fixture shape hid real devices from the parsers.
