"""Tests for the redesigned ``macfk`` CLI (integration surface).

These mirror the original ``test_macos_cli.py`` contract but target the new
analyst-oriented command hierarchy. The real :class:`MacSOCCoreAPI` is used so
module discovery (16 modules) is exercised against the actual ``modules/``
tree — no live macOS dependencies beyond read-only manifest discovery.
"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from macfk.cli import app

runner = CliRunner()


@pytest.fixture
def wide_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COLUMNS", "200")


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "macfk" in result.stdout


def test_config_table_default() -> None:
    """Default config is a table; headers go to stderr, not stdout."""
    result = runner.invoke(app, ["config"])
    assert result.exit_code == 0, result.stderr
    assert "Configuration" in result.stderr
    assert "#0f0d0a" in result.stdout
    for secret in ("password", "token", "api_key"):
        assert secret not in (result.stdout + result.stderr).lower()


def test_config_json_is_pure_stdout() -> None:
    """``--json`` emits pure JSON on stdout, nothing on stderr."""
    result = runner.invoke(app, ["config", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert data["modules_dir"] == "modules"
    assert "palette" in data


def test_modules_table_default(wide_terminal) -> None:
    """``macfk modules`` is a deprecated alias for ``macfk tools list``."""
    result = runner.invoke(app, ["modules"])
    assert result.exit_code == 0, result.stderr
    flat = " ".join(result.stderr.split())
    assert "Deprecated" in flat and "tools list" in flat
    assert "account_hunter" in result.stdout


def test_modules_json_opt_in() -> None:
    """``modules --json`` emits pure JSON on stdout; status on stderr."""
    result = runner.invoke(app, ["modules", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert len(data) == 16
    assert all(m["healthy"] for m in data)


def test_list_alias(wide_terminal) -> None:
    result = runner.invoke(app, ["list"])
    assert result.exit_code == 0
    assert "MODULE" in result.stdout
    assert "account_hunter" in result.stdout


def test_validate_table_default() -> None:
    """``macfk validate`` is a deprecated alias for ``macfk tools doctor``."""
    result = runner.invoke(app, ["validate"])
    assert result.exit_code == 0, result.stderr
    assert "MacSOC health" in result.stderr
    assert "account_hunter" in result.stdout


def test_validate_json() -> None:
    result = runner.invoke(app, ["validate", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert "health" in data and "modules" in data and "permissions" in data
    assert len(data["modules"]) == 16


def test_doctor_sections() -> None:
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, result.stderr
    assert "MacSOC health" in result.stderr
    assert "Permissions" in result.stderr
    assert "Modules" in result.stderr
    assert "16/16 healthy" in result.stderr


def test_doctor_json() -> None:
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert "health" in data and "modules" in data and "permissions" in data
    assert len(data["modules"]) == 16


def test_csv_format() -> None:
    result = runner.invoke(app, ["modules", "-f", "csv"])
    assert result.exit_code == 0, result.stderr
    lines = result.stdout.splitlines()
    assert lines[0] == "MODULE,NAME,CATEGORY,HEALTH,DESCRIPTION"
    assert any("account_hunter" in line for line in lines)


def test_plain_format() -> None:
    result = runner.invoke(app, ["modules", "--plain"])
    assert result.exit_code == 0, result.stderr
    lines = result.stdout.splitlines()
    assert "\t" in lines[0]
    assert any("account_hunter" in line for line in lines)


def test_global_flags_before_and_after_subcommand() -> None:
    """Global output flags work before *or* after the subcommand."""
    before = runner.invoke(app, ["--json", "config"])
    after = runner.invoke(app, ["config", "--json"])
    for result in (before, after):
        assert result.exit_code == 0, result.stderr
        assert result.stderr == "", result.stderr
        json.loads(result.stdout)
    assert before.stdout == after.stdout


def test_no_color_suppresses_ansi() -> None:
    result = runner.invoke(app, ["--no-color", "modules"])
    assert result.exit_code == 0
    assert "\033[" not in result.stdout


def test_quiet_suppresses_summary() -> None:
    result = runner.invoke(app, ["modules", "--plain", "-q"])
    assert result.exit_code == 0
    assert result.stderr == ""
    assert "account_hunter" in result.stdout


def test_run_executes_module_without_deprecation() -> None:
    """``macfk run <id>`` executes the module and emits no deprecation hint."""
    result = runner.invoke(app, ["run", "device_hunter"])
    assert "Deprecated" not in result.stderr, result.stderr
    assert "running device_hunter" in result.stderr


def test_run_unknown_module_exits_nonzero_no_hint() -> None:
    """``macfk run <unknown>`` runs the module (which errors) with no hint."""
    result = runner.invoke(app, ["run", "no_such_module"])
    assert "Deprecated" not in result.stderr, result.stderr
    assert result.exit_code != 0, result.stderr


def test_reports_lists_types() -> None:
    result = runner.invoke(app, ["reports"])
    assert result.exit_code == 0
    assert "module" in result.stdout
    assert "executive_summary" in result.stdout
