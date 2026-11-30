"""DeviceHunter module entry point implementing the SecurityModule protocol.

DeviceHunter performs a read-only snapshot of peripheral and hardware state:
USB inventory with vendor/product IDs, storage and external disk inventory,
Bluetooth and paired device inventory, iPhone/iPad pairing where accessible,
and devices on Thunderbolt/PCI/FireWire buses. It never blocks, ejects, or
otherwise modifies any device.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from core.contracts import (
    CollectionGap,
    ModuleResult,
    ModuleStatus,
)

from .collector import DATA_TYPES, collect_devices
from .detections import run_detections
from .normalizer import normalize_outcome, observation_to_model


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def create_module():
    return DeviceHunter()


def _gap_reason(gap: str, errors: list[str]) -> tuple[str, str | None]:
    """Describe *why* a source failed, and the permission that would close it."""
    source = gap.removesuffix("_inventory")
    if source == "paired":
        source = "pairing"
    keywords = (
        source,
        DATA_TYPES.get(source, "").lower(),
        "pairing" if source == "pairing" else "",
    )
    related = [
        e for e in errors if any(k and k in e.lower() for k in keywords)
    ] or errors
    joined = " ".join(related).lower()
    if (
        "permission" in joined
        or "not readable" in joined
        or "operation not permitted" in joined
    ):
        return (
            (
                "Collection restricted by OS permissions (Full Disk Access / TCC); "
                "the source could not be read"
            ),
            "full_disk_access",
        )
    if "truncated" in joined:
        return (
            "Collector output exceeded the capture cap; partial inventory was discarded",
            None,
        )
    if "not valid json" in joined:
        return (
            "Collector returned unparseable data; inventory could not be trusted",
            None,
        )
    if "fixture" in joined:
        return ("Synthetic fixture for this source is missing or unreadable", None)
    if "failed" in joined or "unavailable" in joined:
        return ("Collection command failed or the tool is unavailable", None)
    return ("Collection source unavailable", None)


class DeviceHunter:
    def describe(self) -> dict[str, Any]:
        return {
            "id": "device_hunter",
            "name": "DeviceHunter",
            "version": "1.0.0",
            "description": (
                "Investigates peripherals and hardware: USB inventory with "
                "vendor and product IDs, storage and external disk inventory, "
                "Bluetooth and paired device inventory, iPhone/iPad pairing "
                "where accessible, and devices on Thunderbolt/PCI/FireWire buses. "
                "Read-only; never blocks or ejects peripherals."
            ),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        started_at = _utc_now()
        module_id = str(context.get("module_id", "device_hunter"))
        module_version = str(context.get("module_version", "1.0.0"))

        config = _load_config()
        if isinstance(options, dict):
            for key, value in options.items():
                if key == "detection" and isinstance(value, dict):
                    config.setdefault("detection", {}).update(value)
                elif key == "collection" and isinstance(value, dict):
                    config.setdefault("collection", {}).update(value)
                else:
                    config[key] = value

        fixture_dir = options.get("fixture_dir") if isinstance(options, dict) else None
        collection_cfg = config.get("collection", {})
        configured_sources = (
            collection_cfg.get("sources") if isinstance(collection_cfg, dict) else None
        )
        sources = options.get("sources") if isinstance(options, dict) else None
        if sources is None:
            sources = configured_sources
        if isinstance(sources, str):
            sources = [sources]
        detection_cfg = config.get("detection", {})
        hints = (
            detection_cfg.get("storage_name_hints")
            if isinstance(detection_cfg, dict)
            else None
        )

        executor = options.get("executor") if isinstance(options, dict) else None
        from core.execution.subprocess_runner import run_command

        if executor is None:
            executor = run_command

        outcome = await collect_devices(
            executor=executor,
            fixture_dir=fixture_dir,
            sources=list(sources) if sources else None,
            storage_name_hints=hints,
        )

        observations = normalize_outcome(outcome, module_id=module_id)
        detection_config = detection_cfg if isinstance(detection_cfg, dict) else {}
        findings = run_detections(observations, config={"detection": detection_config})

        collection_gaps: list[CollectionGap] = []
        for gap in outcome.gaps:
            reason, permission = _gap_reason(gap, outcome.errors)
            collection_gaps.append(
                CollectionGap(
                    resource=gap,
                    reason=reason,
                    required_permission=permission,
                )
            )
        errors = list(outcome.errors)
        status = (
            ModuleStatus.PARTIAL
            if (collection_gaps or errors)
            else ModuleStatus.SUCCESS
        )

        return ModuleResult(
            module_id=module_id,
            module_version=module_version,
            started_at=started_at,
            completed_at=_utc_now(),
            status=status,
            observations=[observation_to_model(o) for o in observations],
            findings=findings,
            evidence=[],
            warnings=[],
            errors=errors,
            collection_gaps=collection_gaps,
            statistics={
                "usb_devices": len(outcome.usb_devices),
                "storage_devices": len(outcome.storage_devices),
                "bluetooth_devices": len(outcome.bluetooth_devices),
                "paired_devices": len(outcome.paired_devices),
                "hardware_components": len(outcome.hardware_components),
                "observations": len(observations),
                "findings": len(findings),
                "collection_gaps": len(collection_gaps),
                "tools_used": outcome.tools_used,
                "snapshot_hashes": outcome.snapshot_hashes,
            },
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
