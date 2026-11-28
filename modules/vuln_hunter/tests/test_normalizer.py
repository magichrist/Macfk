"""Tests for VulnHunter inventory normalization (T-07-01).

Every observation must conform to the shared Observation schema
(schemas/observation.schema.json). Synthetic fixtures only.
"""

from __future__ import annotations

import jsonschema

from modules.vuln_hunter.normalizer import InventoryNormalizer

SCHEMA_PATH = "schemas/observation.schema.json"


def _schema() -> dict:
    import json
    from pathlib import Path

    return json.loads(
        Path(__file__).resolve().parents[3].joinpath(SCHEMA_PATH).read_text()
    )


def _validate(observation) -> None:
    jsonschema.validate(observation.model_dump(), _schema())


def test_normalize_application_full_record():
    normalizer = InventoryNormalizer()
    obs = normalizer.normalize_application(
        {
            "name": "Safari",
            "version": "18.0",
            "vendor": "Apple",
            "bundle_id": "com.apple.Safari",
            "path": "/Applications/Safari.app",
            "source": "applications",
            "supported": True,
            "latest_version": "18.1",
            "outdated": True,
        }
    )
    assert obs.object_type == "application"
    assert obs.object_identifier == "com.apple.Safari"
    assert obs.attributes["version"] == "18.0"
    assert obs.attributes["vendor"] == "Apple"
    assert obs.attributes["supported"] is True
    assert obs.attributes["outdated"] is True
    assert obs.source == "vuln_hunter_inventory"
    assert obs.module_id == "vuln_hunter"
    _validate(obs)


def test_normalize_application_missing_fields_defaults():
    normalizer = InventoryNormalizer()
    obs = normalizer.normalize_application({})
    assert obs.object_type == "application"
    assert obs.object_identifier == "unknown"
    assert obs.attributes["name"] == ""
    assert obs.attributes["version"] == "unknown"
    assert obs.attributes["vendor"] == "unknown"
    assert obs.attributes["supported"] is True
    assert obs.attributes["outdated"] is False
    _validate(obs)


def test_normalize_all_covers_all_inventory_types():
    normalizer = InventoryNormalizer()
    raw = {
        "applications": [
            {"name": "App", "version": "1.0", "bundle_id": "com.example.app"}
        ],
        "browsers": [
            {"name": "Firefox", "version": "130.0", "path": "/Applications/Firefox.app"}
        ],
        "packages": [{"name": "requests", "version": "2.31.0", "manager": "pip"}],
        "homebrew": [{"name": "wget", "version": "1.21.4"}],
        "dev_dependencies": [
            {
                "name": "eslint",
                "version": "8.0.0",
                "ecosystem": "npm",
                "manifest": "package.json",
            }
        ],
        "libraries": [
            {
                "name": "libcrypto",
                "version": "3.0.0",
                "path": "/usr/lib/libcrypto.dylib",
                "vulnerable": False,
            }
        ],
    }
    observations = normalizer.normalize_all(raw)
    assert len(observations) == 6
    types = [o.object_type for o in observations]
    assert types == [
        "application",
        "browser",
        "package",
        "homebrew_formula",
        "dev_dependency",
        "library",
    ]
    for obs in observations:
        assert obs.module_id == "vuln_hunter"
        assert obs.observation_id
        assert obs.timestamp
        _validate(obs)


def test_normalize_all_empty_input():
    assert InventoryNormalizer().normalize_all({}) == []
    assert (
        InventoryNormalizer().normalize_all(
            {
                "applications": [],
                "browsers": [],
                "packages": [],
                "homebrew": [],
                "dev_dependencies": [],
                "libraries": [],
            }
        )
        == []
    )


def test_normalize_observation_ids_are_unique():
    normalizer = InventoryNormalizer()
    raw = {"applications": [{"name": "A"}, {"name": "B"}, {"name": "C"}]}
    observations = normalizer.normalize_all(raw)
    ids = [o.observation_id for o in observations]
    assert len(set(ids)) == len(ids)


def test_normalize_library_vulnerable_flag():
    normalizer = InventoryNormalizer()
    obs = normalizer.normalize_library(
        {
            "name": "libvuln",
            "version": "1.0",
            "vulnerable": True,
            "cve_ids": ["CVE-2024-0001"],
        }
    )
    assert obs.object_type == "library"
    assert obs.attributes["vulnerable"] is True
    assert obs.attributes["cve_ids"] == ["CVE-2024-0001"]
