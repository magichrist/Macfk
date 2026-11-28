"""The module manifest validates against the frozen manifest schema."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import yaml

SCHEMA = json.loads(
    Path("schemas/module_manifest.schema.json").read_text(encoding="utf-8")
)
MANIFEST = Path(__file__).resolve().parents[1] / "manifest.yaml"


def test_manifest_validates_against_schema():
    data = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    jsonschema.validate(data, SCHEMA)
    assert data["id"] == "extension_hunter"
    assert data["execution"]["read_only"] is True
    assert data["permissions"]["root"] == "optional"
