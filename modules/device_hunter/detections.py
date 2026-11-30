"""Detection logic for DeviceHunter.

Detections are implemented in Python because they need baseline comparison
(known-good devices). Findings are evidence-backed and reference the triggering
device observation. DeviceHunter never blocks or ejects peripherals.

Every rule is inventory-first: it records what was observed and why it is
interesting. Known-good baselines suppress noise; no rule takes action.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.contracts import Confidence, Finding, Severity

MODULE_ID = "device_hunter"

_HID_HINTS = ("keyboard", "mouse", "trackpad", "hid", "pointer", "gamepad")


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _new_finding(
    rule_id: str,
    title: str,
    description: str,
    severity: Severity,
    confidence: Confidence,
    observations: list[dict[str, Any]],
    recommended_actions: list[str] | None = None,
) -> Finding:
    related = [
        o.get("observation_id", "") for o in observations if o.get("observation_id")
    ]
    evidence = [
        o.get("evidence_reference") for o in observations if o.get("evidence_reference")
    ]
    return Finding(
        finding_id=uuid4().hex,
        rule_id=rule_id,
        module_id=MODULE_ID,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        status="new",
        first_seen=_utc_now(),
        last_seen=_utc_now(),
        related_observations=related,
        evidence_references=[ref for ref in evidence if ref],
        explanation=description,
        recommended_actions=recommended_actions
        or [
            "Verify the device is authorized and belongs to a known user",
            "Correlate with the event timeline for connection time",
        ],
        references=["https://developer.apple.com/documentation/iokit"],
    )


def _load_config() -> dict[str, Any]:
    from pathlib import Path

    import yaml

    path = Path(__file__).resolve().parent / "config.yaml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def _detection_cfg(config: dict[str, Any]) -> dict[str, Any]:
    value = config.get("detection")
    return value if isinstance(value, dict) else {}


def _allowlist(cfg: dict[str, Any], key: str) -> set[str]:
    values = cfg.get(key) or []
    return {str(v) for v in values} if isinstance(values, list) else set()


def _is_known_good_usb(device: dict[str, Any], config: dict[str, Any]) -> bool:
    detection_cfg = _detection_cfg(config)
    known = _allowlist(detection_cfg, "known_good_usb_devices")
    known_serials = _allowlist(detection_cfg, "known_good_storage_serials")
    attrs = device.get("attributes", {}) or {}
    vendor_id = attrs.get("vendor_id")
    product_id = attrs.get("product_id")
    serial = attrs.get("serial_number")
    if vendor_id and product_id and f"{vendor_id}:{product_id}" in known:
        return True
    return bool(serial and serial in known_serials)


def run_detections(
    observations: list[dict[str, Any]], config: dict[str, Any] | None = None
) -> list[Finding]:
    """Evaluate normalized device observations and return findings."""
    if config is None:
        config = _load_config()
    detection_cfg = _detection_cfg(config)
    enabled = bool(detection_cfg.get("enabled", True))
    if not enabled:
        return []

    findings: list[Finding] = []
    known_external = _allowlist(detection_cfg, "known_good_external_storage")
    known_bluetooth = _allowlist(detection_cfg, "known_good_bluetooth_devices")
    known_paired = _allowlist(detection_cfg, "known_good_paired_devices")
    known_hardware = _allowlist(detection_cfg, "known_good_hardware_devices")

    for observation in observations:
        attributes = observation.get("attributes") or {}
        object_type = observation.get("object_type")
        identifier = str(observation.get("object_identifier") or "")

        # --- Unknown USB storage -------------------------------------------
        if object_type == "usb_device":
            if attributes.get("is_storage") and not _is_known_good_usb(
                observation, config
            ):
                name = attributes.get("name") or "USB storage device"
                vendor_id = attributes.get("vendor_id") or "unknown"
                product_id = attributes.get("product_id") or "unknown"
                serial = attributes.get("serial_number")
                serial_part = f", serial {serial}" if serial else ""
                findings.append(
                    _new_finding(
                        "MAC-DEV-UNKNOWN_USB_STORAGE",
                        "Unknown USB storage device",
                        (
                            f"USB storage device '{name}' (vendor {vendor_id}, product "
                            f"{product_id}{serial_part}) is not in the configured "
                            f"known-good device baseline. Investigate whether this is "
                            f"authorized."
                        ),
                        Severity.MEDIUM,
                        Confidence.MEDIUM,
                        [observation],
                    )
                )

            # --- Composite HID + storage (BadUSB-style) ---------------------
            if attributes.get("is_storage") and (
                str(attributes.get("device_class") or "").lower().startswith("0x03")
                or any(
                    h in str(attributes.get("name") or "").lower() for h in _HID_HINTS
                )
            ):
                findings.append(
                    _new_finding(
                        "MAC-DEV-COMPOSITE_USB_DEVICE",
                        "USB device combines input and storage interfaces",
                        (
                            f"USB device '{attributes.get('name') or identifier}' "
                            "presents both a human-interface and a mass-storage "
                            "interface (a pattern used by BadUSB-style tooling). "
                            "Baseline this device before trusting it."
                        ),
                        Severity.HIGH,
                        Confidence.MEDIUM,
                        [observation],
                        [
                            "Confirm the device make/model normally has both interfaces",
                            "Check when the device was first connected in the timeline",
                            "Compare firmware against a known-good example",
                        ],
                    )
                )

        # --- External / removable storage ----------------------------------
        elif object_type == "storage_device" and (
            attributes.get("external") or attributes.get("removable")
        ):
            uid = str(
                attributes.get("volume_uuid")
                or attributes.get("device_node")
                or identifier
            )
            if (
                uid not in known_external
                and str(attributes.get("device_node") or "") not in known_external
            ):
                findings.append(
                    _new_finding(
                        "MAC-DEV-EXTERNAL_STORAGE",
                        "External storage device present",
                        (
                            f"Volume '{attributes.get('volume_name') or identifier}' "
                            f"({attributes.get('file_system') or 'unknown file system'}) "
                            f"on {attributes.get('device_node') or identifier} is "
                            "external or removable and is not in the known-good "
                            "storage baseline."
                        ),
                        Severity.LOW,
                        Confidence.HIGH,
                        [observation],
                        [
                            "Confirm the disk belongs to an authorized user",
                            "Review files for sensitive data if the device is unexpected",
                        ],
                    )
                )

        # --- Unknown Bluetooth device --------------------------------------
        elif object_type == "bluetooth_device" and bool(
            detection_cfg.get("flag_unknown_bluetooth", True)
        ):
            address = str(attributes.get("address") or identifier)
            if address not in known_bluetooth:
                findings.append(
                    _new_finding(
                        "MAC-DEV-UNKNOWN_BLUETOOTH",
                        "Unrecognized Bluetooth device",
                        (
                            f"Bluetooth device '{attributes.get('name') or identifier}' "
                            f"({address}, {attributes.get('device_type') or 'unknown type'}) "
                            f"is {'connected' if attributes.get('connected') else 'paired but not connected'} "
                            "and is not in the known-good Bluetooth baseline."
                        ),
                        Severity.LOW,
                        Confidence.MEDIUM,
                        [observation],
                        [
                            "Confirm the device is authorized for this host",
                            "Remove pairings for devices that are no longer in use",
                        ],
                    )
                )

        # --- Paired mobile device ------------------------------------------
        elif object_type == "paired_device" and bool(
            detection_cfg.get("flag_new_devices", True)
        ):
            uid = str(attributes.get("identifier") or identifier)
            if uid not in known_paired:
                findings.append(
                    _new_finding(
                        "MAC-DEV-PAIRED_DEVICE",
                        "Paired mobile device detected",
                        (
                            f"Paired device '{attributes.get('name') or 'unknown'}'"
                            + (
                                f" ({attributes.get('device_type')})"
                                if attributes.get("device_type")
                                else ""
                            )
                            + " was observed in the lockdown pairing records and is "
                            "not in the known-good pairing baseline."
                        ),
                        Severity.INFO,
                        Confidence.MEDIUM,
                        [observation],
                    )
                )

        # --- Unexpected DMA-capable peripheral -----------------------------
        elif object_type in ("thunderbolt_device", "firewire_device"):
            name = str(
                attributes.get("device_name_key")
                or attributes.get("name")
                or identifier
            )
            status = str(attributes.get("receptacle_status_key") or "")
            if status:
                if "no_devices_connected" in status:
                    continue  # empty receptacle, not a peripheral
            elif object_type == "firewire_device" and "bus" not in name.lower():
                pass  # legacy FireWire devices have no receptacle status
            else:
                continue  # a bus/controller without an attached device
            if name not in known_hardware and identifier not in known_hardware:
                findings.append(
                    _new_finding(
                        "MAC-DEV-UNEXPECTED_DMA_DEVICE",
                        "Unexpected DMA-capable peripheral on external bus",
                        (
                            f"A device ({name}) is attached to a "
                            f"{object_type.replace('_device', '')} bus and is not in "
                            "the known-good hardware baseline. Such peripherals can "
                            "perform direct memory access."
                        ),
                        Severity.MEDIUM,
                        Confidence.MEDIUM,
                        [observation],
                        [
                            "Verify the peripheral is issued and authorized",
                            "Review Thunderbolt/FireWire device policy for this host",
                        ],
                    )
                )

    return findings
