"""Tests for the unified ``macfk`` CLI (one command controls the project).

Contract
--------
* Default output is a human-readable table on stdout; headers/summaries go to
  stderr so stdout stays clean.
* ``--json`` / ``-f json`` / ``-f csv`` / ``--plain`` are opt-in machine
  formats producing pure data on stdout (parseable by ``jq`` / shell tools).
* ``--no-color``, ``NO_COLOR``, non-TTY suppress ANSI styling.
"""

from __future__ import annotations

import json

from typer.testing import CliRunner

from macfk.cli import app

runner = CliRunner()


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


def test_modules_table_default() -> None:
    result = runner.invoke(app, ["modules"])
    assert result.exit_code == 0, result.stderr
    assert "Modules" in result.stderr
    assert "account_hunter" in result.stdout
    assert "✓ yes" in result.stdout  # health encoded as icon + label


def test_modules_json_opt_in() -> None:
    """``--json`` emits pure JSON on stdout; headers go to stderr."""
    result = runner.invoke(app, ["modules", "--json"])
    assert result.exit_code == 0, result.stderr
    # stdout is machine-parseable JSON; status summary lives on stderr.
    data = json.loads(result.stdout)
    assert len(data) == 16
    assert all(m["healthy"] for m in data)
    assert "Modules" in result.stderr


def test_list_alias() -> None:
    result = runner.invoke(app, ["list"])
    assert result.exit_code == 0
    assert "MODULE" in result.stdout


def test_validate_table_default() -> None:
    result = runner.invoke(app, ["validate"])
    assert result.exit_code == 0, result.stderr
    assert "Manifest validation" in result.stderr
    assert "account_hunter" in result.stdout


def test_validate_json() -> None:
    result = runner.invoke(app, ["validate", "--json"])
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)
    assert len(data) == 16
    assert all(m["status"] == "valid" for m in data)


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
    data = json.loads(result.stdout)
    assert "database" in data and "modules" in data and "permissions" in data
    assert len(data["modules"]) == 16


def test_csv_format() -> None:
    result = runner.invoke(app, ["modules", "-f", "csv"])
    assert result.exit_code == 0, result.stderr
    lines = result.stdout.splitlines()
    assert lines[0] == "MODULE,VERSION,HEALTH,ISSUES"
    assert lines[1].startswith("account_hunter,1.0.0,yes,")


def test_plain_format() -> None:
    result = runner.invoke(app, ["modules", "--plain"])
    assert result.exit_code == 0, result.stderr
    lines = result.stdout.splitlines()
    assert "\t" in lines[0]
    assert "account_hunter" in lines[1]


def test_global_flags_before_and_after_subcommand() -> None:
    """Global output flags work before *or* after the subcommand."""
    before = runner.invoke(app, ["--json", "config"])
    after = runner.invoke(app, ["config", "--json"])
    for result in (before, after):
        assert result.exit_code == 0, result.stderr
        assert result.stderr == "", result.stderr
        json.loads(result.stdout)  # pure JSON
    assert before.stdout == after.stdout


def test_no_color_suppresses_ansi() -> None:
    result = runner.invoke(app, ["--no-color", "modules"])
    assert result.exit_code == 0
    assert "\033[" not in result.stdout


def test_quiet_suppresses_summary() -> None:
    result = runner.invoke(app, ["modules", "--plain", "-q"])
    assert result.exit_code == 0
    assert "discovered" not in result.stderr
    assert "account_hunter" in result.stdout


def test_run_example_module_table() -> None:
    result = runner.invoke(
        app, ["run", "example_mod", "--modules-dir", "apps/launcher"]
    )
    assert result.exit_code == 0, result.stderr
    assert "Module run: example_mod" in result.stderr
    assert "✓ SUCCESS" in result.stderr
    assert "Example finding" in result.stdout


def test_run_example_module_json() -> None:
    result = runner.invoke(
        app, ["run", "example_mod", "--modules-dir", "apps/launcher", "--json"]
    )
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["status"] == "SUCCESS"
    assert len(data["findings"]) >= 1


def test_run_unknown_module_exits_nonzero() -> None:
    result = runner.invoke(app, ["run", "no_such_module"])
    assert result.exit_code != 0
    assert "unknown module" in result.stderr


def test_reports_lists_types() -> None:
    result = runner.invoke(app, ["reports"])
    assert result.exit_code == 0
    assert "module" in result.stdout
    assert "executive_summary" in result.stdout
