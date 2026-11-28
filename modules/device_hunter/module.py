"""DeviceHunter module entry point implementing the SecurityModule protocol.

DeviceHunter performs a read-only snapshot of peripheral and hardware state:
USB inventory with vendor/product IDs, storage and external disk inventory,
Bluetooth and paired device inventory, and iPhone/iPad pairing where
accessible. It never blocks, ejects, or otherwise modifies any device.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from core.contracts import (
    CollectionGap,
    ModuleResult,
    ModuleStatus,
)

from .collector import collect_devices
from .detections import run_detections
from .normalizer import normalize_outcome, observation_to_model


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def create_module():
    return DeviceHunter()


class DeviceHunter:
    def describe(self) -> dict[str, Any]:
        return {
            "id": "device_hunter",
            "name": "DeviceHunter",
            "version": "1.0.0",
            "description": (
                "Investigates peripherals and hardware: USB inventory with "
                "vendor and product IDs, storage and external disk inventory, "
                "Bluetooth and paired device inventory, and iPhone/iPad pairing "
                "where accessible. Read-only; never blocks or ejects peripherals."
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
                else:
                    config[key] = value

        fixture_dir = options.get("fixture_dir") if isinstance(options, dict) else None
        sources = options.get("sources") if isinstance(options, dict) else None

        executor = options.get("executor") if isinstance(options, dict) else None
        from core.execution.subprocess_runner import run_command

        if executor is None:
            executor = run_command

        outcome = await collect_devices(
            executor=executor,
            fixture_dir=fixture_dir,
            sources=sources,
        )

        observations = normalize_outcome(outcome, module_id=module_id)
        detection_config = (
            config.get("detection", {}) if isinstance(config, dict) else {}
        )
        findings = run_detections(observations, config={"detection": detection_config})

        collection_gaps = [
            CollectionGap(
                resource=gap,
                reason="collection source unavailable or permission restricted",
                required_permission=None,
            )
            for gap in outcome.gaps
        ]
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
                "observations": len(observations),
                "findings": len(findings),
                "collection_gaps": len(collection_gaps),
                "tools_used": outcome.tools_used,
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
