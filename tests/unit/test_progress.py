"""Tests for the interactive module-run progress display."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from macfk.cli import app
from macfk.progress import module_progress

runner = CliRunner()


@pytest.fixture
def fake_core(monkeypatch):
    from apps.workbench.tests.fakes import FakeCoreAPI

    fake = FakeCoreAPI()
    monkeypatch.setattr("macfk.cli._core", lambda *a, **k: fake)
    return fake


def test_module_progress_disabled_is_noop(capsys) -> None:
    with module_progress("mod_a", enabled=False):
        pass
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_module_progress_enabled_never_writes_to_stdout(capsys) -> None:
    """The bar targets stderr; stdout stays pure even when the display is
    suppressed by a non-TTY (as under CliRunner)."""
    with module_progress("mod_a", enabled=True):
        pass
    captured = capsys.readouterr()
    assert captured.out == ""


def test_json_format_has_no_progress_on_stderr(fake_core) -> None:
    """Machine formats keep stderr clean so stdout stays parseable."""
    result = runner.invoke(app, ["run", "mod_a", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr


def test_quiet_has_no_progress_or_summary(fake_core) -> None:
    result = runner.invoke(app, ["run", "mod_a", "--quiet"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr


def test_human_format_still_shows_summary(fake_core) -> None:
    result = runner.invoke(app, ["run", "mod_a"])
    assert result.exit_code == 0, result.stderr
    assert "Run: mod_a" in result.stderr
    assert "finding(s)" in result.stderr
