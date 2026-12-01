"""CLI wiring for the honeypot target argument.

Backed by a synthetic CoreAPI — no live filesystem watch is started.
"""

from __future__ import annotations

import json

from typer.testing import CliRunner

from macfk.cli import app
from tests.fakes.core_api import FakeCoreAPI

runner = CliRunner()


def test_run_passes_optional_target_as_module_option(monkeypatch) -> None:
    fake = FakeCoreAPI()
    monkeypatch.setattr("macfk.cli._core", lambda *a, **k: fake)
    result = runner.invoke(app, ["run", "honeypot", "/tmp/honey.txt"])
    assert result.exit_code == 0, result.stderr
    assert fake.captured_runs[-1]["options"] == {"target_path": "/tmp/honey.txt"}
    assert fake.captured_runs[-1]["context"]["module"] == "honeypot"


def test_run_without_target_sends_no_options(monkeypatch) -> None:
    fake = FakeCoreAPI()
    monkeypatch.setattr("macfk.cli._core", lambda *a, **k: fake)
    result = runner.invoke(app, ["run", "net_hunter"])
    assert result.exit_code == 0, result.stderr
    assert fake.captured_runs[-1]["options"] == {}


def test_honeypot_write_flag_is_the_alarm_log(monkeypatch, tmp_path) -> None:
    """`-w` names the alarm store for honeypot — never a ModuleResult JSON."""
    fake = FakeCoreAPI()
    monkeypatch.setattr("macfk.cli._core", lambda *a, **k: fake)
    alarm_log = tmp_path / "my-alarms.jsonl"
    result = runner.invoke(
        app, ["run", "honeypot", "/tmp/honey.txt", "-w", str(alarm_log)]
    )
    assert result.exit_code == 0, result.stderr
    assert fake.captured_runs[-1]["options"] == {
        "target_path": "/tmp/honey.txt",
        "watch": {"alarm_log": str(alarm_log)},
    }
    assert "alarms" in result.stderr
    # No JSON export was written to that path by the CLI.
    assert not alarm_log.exists()


def test_other_modules_keep_write_as_json_export(monkeypatch, tmp_path) -> None:
    """The `-w` override is scoped to honeypot only."""
    fake = FakeCoreAPI()
    monkeypatch.setattr("macfk.cli._core", lambda *a, **k: fake)
    export = tmp_path / "result.json"
    result = runner.invoke(app, ["run", "net_hunter", "-w", str(export)])
    assert result.exit_code == 0, result.stderr
    assert fake.captured_runs[-1]["options"] == {}
    data = json.loads(export.read_text())
    assert data["module_id"] == fake.run_module_result.module_id
    assert "findings" in data


def test_run_shows_watch_statistics_on_stderr(monkeypatch) -> None:
    fake = FakeCoreAPI()
    fake.run_module_result.statistics = {
        "alarms_written": 3,
        "access_events": 3,
        "watch_stop_reason": "signal",
        "alarms_deduplicated": 7,
        "fs_usage_lines_unparsed": 1,
        "alarm_log": "/tmp/hp.log",
    }
    monkeypatch.setattr("macfk.cli._core", lambda *a, **k: fake)
    result = runner.invoke(app, ["run", "honeypot", "/tmp/honey.txt"])
    assert result.exit_code == 0, result.stderr
    assert "watch:" in result.stderr
    assert "source=fs_usage" in result.stderr
    assert "alarms=3" in result.stderr
    assert "dedup=7" in result.stderr
    assert "stop=signal" in result.stderr
    # The summary describes the single fs_usage source, no collector health.
    assert "ready=" not in result.stderr
    assert "drop=" not in result.stderr
