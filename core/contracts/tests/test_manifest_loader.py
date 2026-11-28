"""Tests for the module manifest loader (agent-00 owned)."""

from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from core.contracts.manifest_loader import (
    load_manifest,
    missing_permissions,
)

FIXTURES = Path(__file__).resolve().parents[3] / "schemas" / "examples" / "manifests"


def test_valid_manifest_loads_and_validates() -> None:
    manifest = load_manifest(FIXTURES / "valid.yaml")
    assert manifest.id == "persistence_hunter"
    assert manifest.name == "PersistenceHunter"
    assert manifest.version == "1.0.0"
    assert manifest.execution.read_only is True
    assert manifest.platform.architectures == ["arm64", "x86_64"]
    assert manifest.permissions.root == "optional"
    assert manifest.outputs == ["observation", "finding", "evidence_reference"]


def test_valid_manifest_passes_json_schema() -> None:
    import json

    schema = json.loads(
        (
            Path(__file__).resolve().parents[3]
            / "schemas"
            / "module_manifest.schema.json"
        ).read_text()
    )
    import yaml

    data = yaml.safe_load((FIXTURES / "valid.yaml").read_text())
    jsonschema.validate(data, schema)


def test_invalid_module_id_is_rejected() -> None:
    with pytest.raises((ValidationError, jsonschema.ValidationError)):
        load_manifest(FIXTURES / "invalid_id.yaml")


def test_missing_required_field_is_rejected() -> None:
    with pytest.raises((ValidationError, jsonschema.ValidationError)):
        load_manifest(FIXTURES / "missing_required.yaml")


def test_missing_permissions_reports_required_unavailable() -> None:
    manifest = load_manifest(FIXTURES / "valid.yaml")
    # Both declared permissions are optional: nothing missing.
    assert (
        missing_permissions(manifest, {"root": True, "full_disk_access": False}) == []
    )


def test_missing_permissions_flags_required() -> None:
    manifest = load_manifest(FIXTURES / "valid.yaml")
    manifest.permissions.root = "required"  # type: ignore[assignment]
    missing = missing_permissions(manifest, {"root": False, "full_disk_access": True})
    assert missing == ["root"]
