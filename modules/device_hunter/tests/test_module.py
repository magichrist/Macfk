"""Integration tests for the DeviceHunter module end-to-end.

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import asyncio

import jsonschema

from core.contracts import ModuleResult
from core.contracts.enums import ModuleStatus
from modules.device_hunter.module import DeviceHunter

FIXTURE_DIR = "modules/device_hunter/tests/fixtures"


def _run(coro):
    return asyncio.run(coro)


def _schema(name):
    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    return json.loads((repo_root / "schemas" / name).read_text())


def test_module_describe_returns_metadata() -> None:
    module = DeviceHunter()
    desc = module.describe()
    assert desc["id"] == "device_hunter"
    assert desc["name"] == "DeviceHunter"
    assert "version" in desc


def test_module_run_with_fixture_returns_schema_valid_result() -> None:
    module = DeviceHunter()
    result = _run(
        module.run(
            context={"module_id": "device_hunter", "module_version": "1.0.0"},
            options={"fixture_dir": FIXTURE_DIR},
        )
    )

    assert isinstance(result, ModuleResult)
    assert result.module_id == "device_hunter"
    assert result.status in (ModuleStatus.SUCCESS, ModuleStatus.PARTIAL)
    assert len(result.observations) > 0

    usb_obs = [o for o in result.observations if o.object_type == "usb_device"]
    storage_obs = [o for o in result.observations if o.object_type == "storage_device"]
    assert len(usb_obs) == 4
    assert len(storage_obs) == 2

    # Every observation and finding validates against its schema.
    for obs in result.observations:
        jsonschema.validate(obs.model_dump(), _schema("observation.schema.json"))
    for finding in result.findings:
        jsonschema.validate(finding.model_dump(), _schema("finding.schema.json"))

    # The unknown USB storage device (0x1234:0x5678) should be flagged; the
    # known-good Apple storage (0x05ac:0x1234) should not.
    finding_ids = [f.rule_id for f in result.findings]
    assert "MAC-DEV-UNKNOWN_USB_STORAGE" in finding_ids, finding_ids


def test_module_run_missing_fixture_returns_partial_with_gap() -> None:
    module = DeviceHunter()
    result = _run(
        module.run(
            context={"module_id": "device_hunter", "module_version": "1.0.0"},
            options={"fixture_dir": "/nonexistent/dir"},
        )
    )
    assert result.status == ModuleStatus.PARTIAL
    assert len(result.collection_gaps) >= 1
    assert any(gap.resource == "usb_inventory" for gap in result.collection_gaps)
