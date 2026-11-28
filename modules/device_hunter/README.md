# DeviceHunter — Peripheral and Hardware Security Inspection

Read-only snapshot inspection of macOS peripherals and connected hardware.
DeviceHunter inventories USB devices (with vendor and product IDs), storage and
external disks, Bluetooth devices, paired devices, and iPhone/iPad pairing
records where accessible.

## Purpose

Understand what hardware is connected to a Mac and flag unexpected or unknown
USB storage devices for investigation. DeviceHunter is strictly read-only: it
never blocks, ejects, or otherwise modifies any peripheral.

## Collection sources (read-only, snapshot)

| Source | Tool / location | What it captures |
|--------|-----------------|------------------|
| USB | `/usr/sbin/system_profiler -json SPUSBDataType` | USB device tree: name, vendor ID, product ID, serial, speed, class |
| Storage | `/usr/sbin/system_profiler -json SPStorageDataType` | Disks: device node, protocol, size, removable, external, mount point |
| Bluetooth | `/usr/sbin/system_profiler -json SPBluetoothDataType` | Paired/connected Bluetooth devices |
| Pairing | `~/Library/Lockdown` (plist files) | iPhone/iPad pairing records (where accessible) |

Each source is collected independently. If one source is unavailable, the
others still run and the failure is reported as a collection gap.

## Important limitation — snapshot, not continuous monitoring

Device enumeration is a point-in-time snapshot. It is not continuous device
monitoring and does not observe connection/disconnection events in real time.

## Permissions

- Root: optional. Some device inventory and lockdown pairing records require
  elevated access; when unavailable, collection is reported as a gap and the
  module returns `PARTIAL`.
- Full Disk Access: optional.

## No automatic remediation

DeviceHunter never blocks, ejects, disables, or otherwise modifies a
peripheral. Unknown-device alerts are informational only.

## Configuration

See `config.yaml`. Tunable values include known-good USB devices
(`vendor_id:product_id`), known-good storage serials, storage name hints, and
whether new devices are flagged.

## Detections

- `MAC-DEV-UNKNOWN_USB_STORAGE`: a USB mass-storage device whose vendor/product
  is not in the known-good baseline (MEDIUM).
- `MAC-DEV-PAIRED_DEVICE`: paired mobile device observed (INFO, only when
  `flag_new_devices` is enabled).

## Sample output

See `sample_output/`. All sample output is synthetic; nothing depends on a live
Mac.