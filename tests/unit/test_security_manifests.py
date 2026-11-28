"""Security tests for module manifest validation (threat model #6: malicious module manifests).

Verifies that untrusted or malformed manifests are rejected before a module is
ever loaded, using only synthetic fixture manifests. No live Mac dependency.
"""

import json
from pathlib import Path

import jsonschema
import pytest
import yaml

from core.contracts.manifest_loader import load_manifest, missing_permissions

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = REPO_ROOT / "schemas"


def _write_manifest(tmp_path: Path, data: dict) -> Path:
    path = tmp_path / "manifest.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _schema() -> dict:
    return json.loads(
        (SCHEMAS / "module_manifest.schema.json").read_text(encoding="utf-8")
    )


def _valid_base() -> dict:
    return {
        "id": "good_mod",
        "name": "Good Module",
        "version": "1.0.0",
        "description": "A good module.",
        "platform": {"os": "macos", "architectures": ["arm64"]},
        "execution": {"mode": "snapshot", "read_only": True, "timeout": 30},
        "permissions": {"root": "optional", "full_disk_access": "optional"},
        "dependencies": [],
        "outputs": ["observation"],
    }


def test_load_manifest_accepts_valid_manifest(tmp_path: Path) -> None:
    path = _write_manifest(tmp_path, _valid_base())
    manifest = load_manifest(path)
    assert manifest.id == "good_mod"
    assert manifest.version == "1.0.0"


def test_load_manifest_rejects_non_mapping_yaml(tmp_path: Path) -> None:
    path = tmp_path / "manifest.yaml"
    path.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="manifest must be a YAML mapping"):
        load_manifest(path)


def test_load_manifest_rejects_bad_module_id_pattern(tmp_path: Path) -> None:
    data = _valid_base()
    data["id"] = "Bad Id!"  # violates ^[a-z][a-z0-9_]*$
    path = _write_manifest(tmp_path, data)
    with pytest.raises(Exception):
        load_manifest(path)


def test_load_manifest_rejects_bad_semver(tmp_path: Path) -> None:
    data = _valid_base()
    data["version"] = "not-a-version"
    path = _write_manifest(tmp_path, data)
    with pytest.raises(Exception):
        load_manifest(path)


def test_load_manifest_rejects_missing_required_field(tmp_path: Path) -> None:
    data = _valid_base()
    del data["outputs"]  # required, min_length 1
    path = _write_manifest(tmp_path, data)
    with pytest.raises(Exception):
        load_manifest(path)


def test_load_manifest_rejects_unsupported_os(tmp_path: Path) -> None:
    data = _valid_base()
    data["platform"] = {"os": "linux", "architectures": ["x86_64"]}
    path = _write_manifest(tmp_path, data)
    with pytest.raises(Exception):
        load_manifest(path)


def test_missing_permissions_identifies_required_unavailable() -> None:
    # Build a manifest directly via the schema-validated loader using a temp file.
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        data = _valid_base()
        data["permissions"] = {
            "root": "required",
            "full_disk_access": "required",
            "tcc": [],
            "entitlements": [],
            "notes": "needs both",
        }
        path = _write_manifest(Path(td), data)
        manifest = load_manifest(path)

    available = {"root": False, "full_disk_access": False}
    missing = missing_permissions(manifest, available)
    assert set(missing) == {"root", "full_disk_access"}


def test_missing_permissions_ignores_optional_and_unavailable() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        data = _valid_base()
        data["permissions"] = {
            "root": "optional",
            "full_disk_access": "unavailable",
            "tcc": [],
            "entitlements": [],
            "notes": "none required",
        }
        path = _write_manifest(Path(td), data)
        manifest = load_manifest(path)

    # Nothing granted; only "required" counts as missing.
    assert missing_permissions(manifest, {}) == []
    # Granting root doesn't matter; it's optional.
    assert missing_permissions(manifest, {"root": True}) == []


def test_schema_rejects_additional_properties(tmp_path: Path) -> None:
    data = _valid_base()
    data["platform"]["extra_field"] = "nope"  # additionalProperties: false on platform
    _write_manifest(tmp_path, data)
    schema = _schema()
    validator_cls = jsonschema.validators.validator_for(schema)
    validator = validator_cls(schema)
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(data)
