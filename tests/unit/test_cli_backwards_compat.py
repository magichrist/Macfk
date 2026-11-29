"""Backwards-compatibility tests for the redesigned ``macfk`` CLI.

Old command vocabulary still works but emits a deprecation hint pointing to
the new command. No live system dependencies: backed by a synthetic
:class:`apps.workbench.tests.fakes.FakeCoreAPI`.
"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

import macfk.cli as cli_module
from macfk.cli import app

runner = CliRunner()


@pytest.fixture
def fake_core():
    from apps.workbench.tests.fakes import FakeCoreAPI

    return FakeCoreAPI()


@pytest.fixture
def categorized_core(fake_core):
    """Map the synthetic modules to real categories so grouping renders."""
    cli_module.MODULE_CATEGORY = {
        "mod_a": "Processes",
        "mod_b": "Network",
        "mod_c": "Malware",
    }
    return fake_core


@pytest.fixture
def healthy_core(fake_core):
    """FakeCoreAPI reporting all modules healthy so ``doctor`` exits 0."""
    fake_core.health = lambda: {
        "modules": 3,
        "healthy": 3,
        "unhealthy": 0,
        "ids": sorted(fake_core.modules),
    }
    return fake_core


def _use_fake(monkeypatch: pytest.MonkeyPatch, fake) -> None:
    monkeypatch.setattr("macfk.cli._core", lambda *a, **k: fake)


def _assert_deprecation(stderr: str, old: str, new: str) -> None:
    flat = " ".join(stderr.split())
    assert f"`{old}` is deprecated, use `{new}` instead." in flat


# ------------------------------------------------------------------ aliases


def test_modules_alias(monkeypatch, categorized_core) -> None:
    """``macfk modules`` -> ``macfk tools list`` with deprecation hint."""
    _use_fake(monkeypatch, categorized_core)
    result = runner.invoke(app, ["modules"])
    assert result.exit_code == 0, result.stderr
    _assert_deprecation(result.stderr, "macfk modules", "macfk tools list")
    assert "Tools" in result.stderr


def test_list_alias(monkeypatch, categorized_core) -> None:
    """``macfk list`` -> ``macfk tools list`` with deprecation hint."""
    _use_fake(monkeypatch, categorized_core)
    result = runner.invoke(app, ["list"])
    assert result.exit_code == 0, result.stderr
    _assert_deprecation(result.stderr, "macfk list", "macfk tools list")
    assert "mod_a" in result.stdout


def test_modules_alias_json(monkeypatch, categorized_core) -> None:
    _use_fake(monkeypatch, categorized_core)
    result = runner.invoke(app, ["modules", "--json"])
    assert result.exit_code == 0, result.stderr
    # Machine mode: pure JSON on stdout, nothing on stderr (hint suppressed).
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert len(data) == 3


def test_run_alias(monkeypatch, fake_core) -> None:
    """``macfk run <id>`` executes the module and emits no deprecation hint."""
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["run", "mod_a"])
    assert result.exit_code == 0, result.stderr
    assert "Deprecated" not in result.stderr
    assert "running mod_a" in result.stderr


def test_findings_alias(monkeypatch, fake_core) -> None:
    """``macfk findings`` -> ``macfk findings list`` with deprecation hint."""
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["findings"])
    assert result.exit_code == 0, result.stderr
    _assert_deprecation(result.stderr, "macfk findings", "macfk findings list")


def test_reports_alias(monkeypatch, fake_core) -> None:
    """``macfk reports`` -> ``macfk report`` with deprecation hint."""
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["reports"])
    assert result.exit_code == 0, result.stderr
    _assert_deprecation(result.stderr, "macfk reports", "macfk report")


def test_doctor_alias(monkeypatch, healthy_core) -> None:
    """``macfk doctor`` -> ``macfk tools doctor`` with deprecation hint."""
    _use_fake(monkeypatch, healthy_core)
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, result.stderr
    _assert_deprecation(result.stderr, "macfk doctor", "macfk tools doctor")
    assert "MacSOC health" in result.stderr


def test_validate_alias(monkeypatch, healthy_core) -> None:
    """``macfk validate`` -> ``macfk tools doctor`` with deprecation hint."""
    _use_fake(monkeypatch, healthy_core)
    result = runner.invoke(app, ["validate"])
    assert result.exit_code == 0, result.stderr
    _assert_deprecation(result.stderr, "macfk validate", "macfk tools doctor")


# ------------------------------------------------------------------ unchanged commands still work


def test_tui_command_unchanged() -> None:
    result = runner.invoke(app, ["tui", "--help"])
    assert result.exit_code == 0
    assert "Textual workbench" in result.stdout


def test_config_unchanged() -> None:
    result = runner.invoke(app, ["config", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["version"] == "0.1.0"
