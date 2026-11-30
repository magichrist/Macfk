"""Command tests for the redesigned ``macfk`` CLI.

Every command: exit codes, output formats, help, errors. Backed by a
synthetic :class:`tests.fakes.core_api.FakeCoreAPI` — no live system
dependencies.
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
    from tests.fakes.core_api import FakeCoreAPI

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


# ------------------------------------------------------------------ scan


def test_scan_host_table(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["scan", "host"])
    assert result.exit_code == 0, result.stderr
    assert "Scan: host" in result.stderr
    assert "running" in result.stderr


def test_scan_host_json(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["scan", "host", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert isinstance(data, dict)
    assert "findings" in data


def test_scan_processes(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["scan", "processes", "--json"])
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)
    assert isinstance(data, dict)
    assert "findings" in data


# ------------------------------------------------------------------ hunt


def test_hunt_persistence_all_users(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["hunt", "persistence", "--all-users", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert isinstance(data, dict)
    assert "findings" in data


def test_hunt_malware(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["hunt", "malware", "--severity", "HIGH", "--json"])
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)
    assert isinstance(data, dict)
    assert "findings" in data


def test_hunt_suspicious_files(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["hunt", "suspicious-files", "--json"])
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)
    assert isinstance(data, dict)
    assert "findings" in data


# ------------------------------------------------------------------ inspect


def test_inspect_process(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["inspect", "process", "1234", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    json.loads(result.stdout)


def test_inspect_file(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["inspect", "file", "/tmp/suspicious", "--json"])
    assert result.exit_code == 0, result.stderr
    json.loads(result.stdout)


def test_inspect_connection(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["inspect", "connection", "127.0.0.1:443", "--json"])
    assert result.exit_code == 0, result.stderr
    json.loads(result.stdout)


# ------------------------------------------------------------------ monitor


def test_monitor_processes(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["monitor", "processes", "--json"])
    assert result.exit_code == 0, result.stderr
    json.loads(result.stdout)


def test_monitor_network(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["monitor", "network", "--json"])
    assert result.exit_code == 0, result.stderr
    json.loads(result.stdout)


def test_monitor_filesystem(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["monitor", "filesystem", "--json"])
    assert result.exit_code == 0, result.stderr
    json.loads(result.stdout)


# ------------------------------------------------------------------ collect


def test_collect_triage_requires_case(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["collect", "triage"])
    assert result.exit_code == 2, result.stderr  # invalid usage


def test_collect_triage_with_case(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["collect", "triage", "--case", "CASE-001", "--json"])
    assert result.exit_code == 0, result.stderr
    json.loads(result.stdout)


def test_collect_forensic(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["collect", "forensic", "--case", "CASE-001", "--json"])
    assert result.exit_code == 0, result.stderr
    json.loads(result.stdout)


def test_collect_logs(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["collect", "logs", "--json"])
    assert result.exit_code == 0, result.stderr
    json.loads(result.stdout)


# ------------------------------------------------------------------ findings


def test_findings_list(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["findings", "list"])
    assert result.exit_code == 0, result.stderr
    assert "Findings" in result.stderr


def test_findings_list_filters(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(
        app,
        ["findings", "list", "--severity", "HIGH", "--status", "new", "--limit", "5", "--json"],
    )
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert isinstance(data, list)


def test_findings_show(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["findings", "show", "f1", "--json"])
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["id"] == "f1"


def test_findings_show_not_found(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["findings", "show", "no-such-finding"])
    assert result.exit_code == 4, result.stderr


def test_findings_search(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["findings", "search", "suspicious", "--json"])
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)
    assert isinstance(data, list)


# ------------------------------------------------------------------ cases


def test_cases_create_list_open_export_cycle(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["cases", "create", "Suspicious login activity", "--json"])
    assert result.exit_code == 0, result.stderr
    case = json.loads(result.stdout)
    assert case["id"] == "CASE-001"
    assert case["status"] == "open"

    result = runner.invoke(app, ["cases", "list", "--json"])
    assert result.exit_code == 0, result.stderr
    cases = json.loads(result.stdout)
    assert len(cases) == 1

    result = runner.invoke(app, ["cases", "open", "CASE-001", "--json"])
    assert result.exit_code == 0, result.stderr
    assert json.loads(result.stdout)["id"] == "CASE-001"

    result = runner.invoke(app, ["cases", "export", "CASE-001", "--json"])
    assert result.exit_code == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["case"]["id"] == "CASE-001"


def test_cases_open_not_found(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["cases", "open", "CASE-999"])
    assert result.exit_code == 4, result.stderr


def test_cases_export_not_found(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["cases", "export", "CASE-999"])
    assert result.exit_code == 4, result.stderr


# ------------------------------------------------------------------ report


def test_report_host(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["report", "host", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert data == {"report": True}


def test_report_incident(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["report", "incident", "CASE-001", "--json"])
    assert result.exit_code == 0, result.stderr
    json.loads(result.stdout)


def test_report_forensic(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["report", "forensic", "CASE-001", "--json"])
    assert result.exit_code == 0, result.stderr
    json.loads(result.stdout)


def test_report_lists_types(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["report"])
    assert result.exit_code == 0, result.stderr
    assert "Report types" in result.stderr
    assert "system_posture" in result.stdout


# ------------------------------------------------------------------ tools


def test_tools_list_groups_by_category(monkeypatch, categorized_core) -> None:
    _use_fake(monkeypatch, categorized_core)
    result = runner.invoke(app, ["tools", "list"])
    assert result.exit_code == 0, result.stderr
    assert "Tools" in result.stderr
    assert "Processes" in result.stdout
    assert "mod_a" in result.stdout


def test_tools_info(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["tools", "info", "mod_a", "--json"])
    assert result.exit_code == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["module"] == "mod_a"


def test_tools_info_not_found(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["tools", "info", "no-such-tool"])
    assert result.exit_code == 4, result.stderr


def test_tools_doctor(monkeypatch, healthy_core) -> None:
    _use_fake(monkeypatch, healthy_core)
    result = runner.invoke(app, ["tools", "doctor"])
    assert result.exit_code == 0, result.stderr
    assert "MacSOC health" in result.stderr
    assert "Permissions" in result.stderr
    assert "Modules" in result.stderr


def test_tools_doctor_json(monkeypatch, healthy_core) -> None:
    _use_fake(monkeypatch, healthy_core)
    result = runner.invoke(app, ["tools", "doctor", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert "health" in data and "permissions" in data and "modules" in data


# ------------------------------------------------------------------ config


def test_config(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["config"])
    assert result.exit_code == 0, result.stderr
    assert "Configuration" in result.stderr
    assert "#0f0d0a" in result.stdout


def test_config_json(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["config", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert data["version"] == "0.1.0"


# ------------------------------------------------------------------ version / help


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "macfk" in result.stdout


def test_every_command_has_examples_in_help() -> None:
    """Each top-level command documents examples in its help."""
    commands = [
        ["scan", "host", "--help"],
        ["hunt", "persistence", "--help"],
        ["inspect", "process", "--help"],
        ["monitor", "processes", "--help"],
        ["collect", "triage", "--help"],
        ["findings", "list", "--help"],
        ["findings", "show", "--help"],
        ["cases", "create", "--help"],
        ["report", "host", "--help"],
        ["tools", "list", "--help"],
        ["tools", "info", "--help"],
        ["tools", "doctor", "--help"],
        ["config", "--help"],
    ]
    for args in commands:
        result = runner.invoke(app, args)
        assert result.exit_code == 0, (args, result.stderr)
        assert "## Examples" in result.stdout, args
        assert "## Exit codes" in result.stdout, args


def test_run_module_failed_exit_code(monkeypatch) -> None:
    """A module run that fails exits 3."""
    from tests.fakes.core_api import FakeCoreAPI
    from core.contracts.enums import ModuleStatus

    fake = FakeCoreAPI()
    fake.run_module_result.status = ModuleStatus.FAILED
    _use_fake(monkeypatch, fake)
    result = runner.invoke(app, ["scan", "host", "--json"])
    assert result.exit_code == 3, result.stderr


def test_bare_macfk_shows_help() -> None:
    """Bare ``macfk`` (no subcommand) shows the command list."""
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert "MacSOC" in result.stdout
    assert "run" in result.stdout
