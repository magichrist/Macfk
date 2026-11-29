"""Output format tests for the redesigned ``macfk`` CLI.

JSON, JSONL, CSV, plain and markdown on stdout; progress/status on stderr.
Every command is backed by a synthetic :class:`apps.workbench.tests.fakes.FakeCoreAPI`
so nothing depends on the live macOS system.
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


def _use_fake(monkeypatch: pytest.MonkeyPatch, fake) -> None:
    monkeypatch.setattr("macfk.cli._core", lambda *a, **k: fake)


# ------------------------------------------------------------------ JSON / JSONL


def test_json_is_pure_stdout(monkeypatch, fake_core) -> None:
    """``--json`` emits pure JSON on stdout and nothing on stderr."""
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["config", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert data["modules_dir"] == "modules"
    assert "palette" in data


def test_tools_list_json(monkeypatch, categorized_core) -> None:
    _use_fake(monkeypatch, categorized_core)
    result = runner.invoke(app, ["tools", "list", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert len(data) == 3
    assert {m["module"] for m in data} == {"mod_a", "mod_b", "mod_c"}


def test_findings_list_jsonl(monkeypatch, fake_core) -> None:
    """``--jsonl`` emits one JSON object per line on stdout."""
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["findings", "list", "--jsonl"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert len(lines) == 3
    assert all(json.loads(line) for line in lines)


def test_findings_show_json(monkeypatch, fake_core) -> None:
    """``findings show`` emits a single JSON object."""
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["findings", "show", "f1", "--json"])
    assert result.exit_code == 0, result.stderr
    assert result.stderr == "", result.stderr
    data = json.loads(result.stdout)
    assert data["id"] == "f1"


# ------------------------------------------------------------------ CSV / plain / markdown


def test_tools_list_csv(monkeypatch, categorized_core) -> None:
    _use_fake(monkeypatch, categorized_core)
    result = runner.invoke(app, ["tools", "list", "-f", "csv"])
    assert result.exit_code == 0, result.stderr
    lines = result.stdout.splitlines()
    assert lines[0] == "MODULE,NAME,CATEGORY,HEALTH,DESCRIPTION"
    assert "mod_a" in lines[1]


def test_tools_list_plain(monkeypatch, categorized_core) -> None:
    _use_fake(monkeypatch, categorized_core)
    result = runner.invoke(app, ["tools", "list", "--plain"])
    assert result.exit_code == 0, result.stderr
    lines = result.stdout.splitlines()
    assert "\t" in lines[0]
    assert "mod_a" in lines[1]


def test_tools_list_markdown(monkeypatch, categorized_core) -> None:
    _use_fake(monkeypatch, categorized_core)
    result = runner.invoke(app, ["tools", "list", "--format", "markdown"])
    assert result.exit_code == 0, result.stderr
    assert "mod_a" in result.stdout


# ------------------------------------------------------------------ stdout vs stderr separation


def test_progress_on_stderr_data_on_stdout(monkeypatch, fake_core) -> None:
    """Execution progress goes to stderr; structured results go to stdout."""
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["scan", "host"])
    assert result.exit_code == 0, result.stderr
    assert "running" in result.stderr
    assert result.stdout  # table rendered on stdout


def test_machine_format_suppresses_stderr(monkeypatch, categorized_core) -> None:
    """Machine formats suppress status text on stderr (success path)."""
    _use_fake(monkeypatch, categorized_core)
    result = runner.invoke(app, ["tools", "list", "--json"])
    assert result.exit_code == 0
    assert result.stderr == "", result.stderr


# ------------------------------------------------------------------ --output


def test_output_writes_file_and_keeps_stdout_empty(monkeypatch, categorized_core, tmp_path) -> None:
    """``--output`` writes to file; stdout stays empty, confirmation on stderr."""
    _use_fake(monkeypatch, categorized_core)
    out_file = tmp_path / "tools.json"
    result = runner.invoke(app, ["tools", "list", "--json", "--output", str(out_file)])
    assert result.exit_code == 0, result.stderr
    assert result.stdout == ""
    assert out_file.exists()
    data = json.loads(out_file.read_text())
    assert len(data) == 3


# Every ModuleResult field plus the CLI's normalized status — the stable
# schema that downstream tools can rely on regardless of which module ran.
MODULE_RESULT_KEYS = {
    "module_id",
    "module_version",
    "started_at",
    "completed_at",
    "status",
    "observations",
    "findings",
    "evidence",
    "warnings",
    "errors",
    "collection_gaps",
    "statistics",
    "overall",
}


def _assert_complete_raw_json(out_file) -> dict:
    """The written file is parseable, complete, and free of TUI styling."""
    raw = out_file.read_bytes()
    assert b"\x1b[" not in raw, "file contains ANSI escape codes"
    for box_char in "╭╮╰╯├┤│─┬┴┼":
        assert box_char.encode() not in raw, "file contains box-drawing characters"
    data = json.loads(raw)
    assert set(data) == MODULE_RESULT_KEYS, (
        f"incomplete schema: missing={MODULE_RESULT_KEYS - set(data)} "
        f"extra={set(data) - MODULE_RESULT_KEYS}"
    )
    assert data["module_id"] == "mod_a"
    assert data["status"] == data["overall"]
    return data


@pytest.mark.parametrize("flag", ["-w", "--write"])
def test_write_flag_writes_complete_raw_json(
    monkeypatch, fake_core, tmp_path, flag
) -> None:
    """``macfk run <id> -w/--write <file>`` writes the whole result as raw
    JSON; the normal human output is still shown on stdout."""
    _use_fake(monkeypatch, fake_core)
    out_file = tmp_path / "run.json"
    result = runner.invoke(app, ["run", "mod_a", flag, str(out_file)])
    assert result.exit_code == 0, result.stderr
    assert out_file.exists()
    assert "Findings" in result.stdout  # human table still displayed on stdout
    assert "Run: mod_a" in result.stderr  # header/summary on stderr
    _assert_complete_raw_json(out_file)


def test_write_flag_findings_are_complete_objects(
    monkeypatch, fake_core, tmp_path
) -> None:
    """Findings and evidence are full objects, not the summarized table rows."""
    _use_fake(monkeypatch, fake_core)
    out_file = tmp_path / "run.json"
    result = runner.invoke(app, ["run", "mod_a", "-w", str(out_file)])
    assert result.exit_code == 0, result.stderr
    data = json.loads(out_file.read_text())
    assert data["findings"], "expected at least one finding from the fake core"
    finding = data["findings"][0]
    for key in (
        "finding_id",
        "rule_id",
        "title",
        "description",
        "severity",
        "confidence",
        "status",
        "first_seen",
        "last_seen",
        "related_observations",
        "evidence_references",
        "explanation",
        "recommended_actions",
        "references",
    ):
        assert key in finding, f"finding missing {key!r}"
    assert data["evidence"], "expected at least one evidence item"
    assert "evidence_id" in data["evidence"][0]


def test_write_flag_equals_form(monkeypatch, fake_core, tmp_path) -> None:
    """``--write=<file>`` equals form writes the same complete document."""
    _use_fake(monkeypatch, fake_core)
    out_file = tmp_path / "run.json"
    result = runner.invoke(app, ["run", "mod_a", f"--write={out_file}"])
    assert result.exit_code == 0, result.stderr
    assert out_file.exists()
    _assert_complete_raw_json(out_file)


def test_write_flag_creates_parent_dirs_and_leaves_no_temp_file(
    monkeypatch, fake_core, tmp_path
) -> None:
    """The write is atomic and creates parent directories; no .tmp is left."""
    _use_fake(monkeypatch, fake_core)
    out_file = tmp_path / "nested" / "deep" / "run.json"
    result = runner.invoke(app, ["run", "mod_a", "-w", str(out_file)])
    assert result.exit_code == 0, result.stderr
    assert out_file.exists()
    assert not list(tmp_path.rglob("*.tmp"))
    _assert_complete_raw_json(out_file)


# ------------------------------------------------------------------ global flags before / after subcommand


def test_global_flags_before_and_after_subcommand(monkeypatch, fake_core) -> None:
    """Global output flags work before *or* after the subcommand."""
    _use_fake(monkeypatch, fake_core)
    before = runner.invoke(app, ["--json", "config"])
    after = runner.invoke(app, ["config", "--json"])
    for result in (before, after):
        assert result.exit_code == 0, result.stderr
        assert result.stderr == "", result.stderr
        json.loads(result.stdout)
    assert before.stdout == after.stdout


# ------------------------------------------------------------------ --no-color / --quiet


def test_no_color_suppresses_ansi(monkeypatch, fake_core) -> None:
    _use_fake(monkeypatch, fake_core)
    result = runner.invoke(app, ["--no-color", "tools", "list"])
    assert result.exit_code == 0
    assert "\033[" not in result.stdout


def test_quiet_suppresses_summary(monkeypatch, categorized_core) -> None:
    _use_fake(monkeypatch, categorized_core)
    result = runner.invoke(app, ["tools", "list", "--plain", "-q"])
    assert result.exit_code == 0
    assert "tool(s)" not in result.stderr
    assert "mod_a" in result.stdout
