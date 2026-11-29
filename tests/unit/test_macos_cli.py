"""Tests for the unified ``macfk`` CLI (one command controls the project)."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from macfk.cli import app

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "macfk" in result.stdout


def test_config_is_json_and_secret_free() -> None:
    result = runner.invoke(app, ["config"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["modules_dir"] == "modules"
    assert "palette" in data
    for secret in ("password", "token", "api_key"):
        assert secret not in json.dumps(data).lower()


def test_modules_lists_all_sixteen() -> None:
    result = runner.invoke(app, ["modules"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert len(data) == 16
    assert all(m["healthy"] for m in data)


def test_list_alias() -> None:
    result = runner.invoke(app, ["list"])
    assert result.exit_code == 0
    assert len(json.loads(result.stdout)) == 16


def test_validate_all_manifests() -> None:
    result = runner.invoke(app, ["validate"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert len(data) == 16
    assert all(m["status"] == "valid" for m in data)


def test_doctor_includes_database_and_modules() -> None:
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert "database" in data and "modules" in data and "permissions" in data
    assert len(data["modules"]) == 16


def test_findings_and_evidence_are_json() -> None:
    for command in ("findings", "evidence"):
        result = runner.invoke(app, [command])
        assert result.exit_code == 0, command
        assert isinstance(json.loads(result.stdout), list)


def test_reports_lists_types() -> None:
    result = runner.invoke(app, ["reports"])
    assert result.exit_code == 0
    types = json.loads(result.stdout)
    assert "module" in types and "executive_summary" in types


def test_run_example_module() -> None:
    result = runner.invoke(
        app, ["run", "example_mod", "--modules-dir", "apps/launcher"]
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["status"] == "SUCCESS"
    assert len(data["findings"]) >= 1


def test_run_unknown_module_exits_nonzero() -> None:
    result = runner.invoke(app, ["run", "no_such_module"])
    assert result.exit_code == 1
