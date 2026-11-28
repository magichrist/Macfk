"""Detection logic for DeviceHunter.

Detections are implemented in Python because they need baseline comparison
(known-good devices). Findings are evidence-backed and reference the triggering
device observation. DeviceHunter never blocks or ejects peripherals.
"""

from __future__ import annotations

from datetime import UTC
from typing import Any
from uuid import uuid4

from core.contracts import Confidence, Finding, Severity

MODULE_ID = "device_hunter"


def _utc_now() -> str:
    from datetime import datetime

    return datetime.now(UTC).isoformat()


def _new_finding(
    rule_id: str,
    title: str,
    description: str,
    severity: Severity,
    confidence: Confidence,
    observations: list[dict[str, Any]],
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
        recommended_actions=[
            "Verify the device is authorized and belongs to a known user",
            "Correlate with the event timeline for connection time",
            "Inspect any removable storage for sensitive data",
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


def _is_known_good_usb(device: dict[str, Any], config: dict[str, Any]) -> bool:
    detection_cfg = (
        config.get("detection", {}) if isinstance(config.get("detection"), dict) else {}
    )
    known = set(detection_cfg.get("known_good_usb_devices", []))
    known_serials = set(detection_cfg.get("known_good_storage_serials", []))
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
    detection_cfg = (
        config.get("detection", {}) if isinstance(config.get("detection"), dict) else {}
    )
    enabled = bool(detection_cfg.get("enabled", True))
    if not enabled:
        return []

    findings: list[Finding] = []

    # --- Unknown USB storage -----------------------------------------------
    for observation in observations:
        if observation.get("object_type") != "usb_device":
            continue
        attributes = observation.get("attributes") or {}
        if not attributes.get("is_storage"):
            continue
        if _is_known_good_usb(observation, config):
            continue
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

    # --- New paired mobile device ------------------------------------------
    if bool(detection_cfg.get("flag_new_devices", False)):
        for observation in observations:
            if observation.get("object_type") != "paired_device":
                continue
            attributes = observation.get("attributes") or {}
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
                        + " was observed in the lockdown pairing records."
                    ),
                    Severity.INFO,
                    Confidence.MEDIUM,
                    [observation],
                )
            )

    return findings
