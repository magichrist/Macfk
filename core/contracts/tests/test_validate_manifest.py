"""Tests for the integration gate manifest validator (agent-00 owned, T-00-09)."""

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "scripts" / "validate_manifest.py"
FIXTURES = REPO_ROOT / "schemas" / "examples" / "manifests"


def load_validator():
    spec = importlib.util.spec_from_file_location("validate_manifest", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_valid_manifest_exits_zero() -> None:
    mod = load_validator()
    assert mod.main([str(FIXTURES / "valid.yaml")]) == 0


def test_invalid_manifest_exits_nonzero() -> None:
    mod = load_validator()
    assert mod.main([str(FIXTURES / "invalid_id.yaml")]) == 1


def test_missing_manifest_exits_error() -> None:
    mod = load_validator()
    assert mod.main(["does_not_exist.yaml"]) == 1
