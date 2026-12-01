"""Human tables must never hide the reason or a module description.

Regression coverage for clipped cells such as
``honeypot needs root for fs_usage and /var/log: ru…``.
"""

from __future__ import annotations

from typer.testing import CliRunner

from core.contracts import CollectionGap, ModuleResult
from core.contracts.enums import ModuleStatus
from macfk.cli import app
from macfk.output import Column, OutputConfig, Renderer
from tests.fakes.core_api import FakeCoreAPI

runner = CliRunner()

LONG_REASON = (
    "honeypot requires root: fs_usage uses the kernel tracing facility "
    "(root only) and /var/log/hp-macfk.log is root-owned, so without "
    "elevation neither the watch nor the alarms can work. Re-run as: "
    "sudo macfk run honeypot <path>"
)
LONG_DESCRIPTION = (
    "Realtime read-only watch over a file or directory. Any access raises an "
    "alarm in /var/log/hp-macfk.log and is reported as an observation and a "
    "finding, including opens, reads, writes and metadata changes."
)


def _use_fake(monkeypatch, fake) -> None:
    monkeypatch.setattr("macfk.cli._core", lambda *a, **k: fake)


def test_renderer_defaults_to_full_cell_values(capsys) -> None:
    value = "z" * 120
    renderer = Renderer(OutputConfig(color=False))
    renderer.rows([{"value": value}], [Column("value", "VALUE")])
    output = capsys.readouterr().out
    # A single unbroken token is folded across lines, but no character is lost.
    assert output.count("z") == len(value)
    assert "…" not in output


def test_run_gap_reason_is_shown_in_full(monkeypatch) -> None:
    monkeypatch.setenv("COLUMNS", "300")
    fake = FakeCoreAPI()
    fake.run_module_result = ModuleResult(
        module_id="honeypot",
        module_version="1.0.0",
        started_at="2026-12-01T00:00:00+00:00",
        completed_at="2026-12-01T00:00:01+00:00",
        status=ModuleStatus.FAILED,
        collection_gaps=[
            CollectionGap(
                resource="honeypot", reason=LONG_REASON, required_permission=None
            )
        ],
    )
    _use_fake(monkeypatch, fake)
    result = runner.invoke(app, ["run", "honeypot", "/tmp/honey.md"])
    assert result.exit_code != 0
    assert LONG_REASON in result.stdout, result.stdout
    assert "ru…" not in result.stdout


def test_tools_list_description_is_shown_in_full(monkeypatch) -> None:
    monkeypatch.setenv("COLUMNS", "300")
    fake = FakeCoreAPI()
    fake.modules["mod_a"].description = LONG_DESCRIPTION
    _use_fake(monkeypatch, fake)
    result = runner.invoke(app, ["tools", "list"])
    assert result.exit_code == 0, result.stderr
    assert LONG_DESCRIPTION in result.stdout, result.stdout
    assert "…" not in result.stdout


def _flatten_table(text: str) -> str:
    """Join wrapped table cells into one searchable line (no border glyphs)."""
    for glyph in "╭╮╰╯├┤┬┴┼─│—":
        text = text.replace(glyph, " ")
    return " ".join(text.split())


def test_narrow_terminal_wraps_reason_instead_of_clipping(monkeypatch) -> None:
    monkeypatch.setenv("COLUMNS", "80")
    fake = FakeCoreAPI()
    fake.run_module_result = ModuleResult(
        module_id="honeypot",
        module_version="1.0.0",
        started_at="2026-12-01T00:00:00+00:00",
        completed_at="2026-12-01T00:00:01+00:00",
        status=ModuleStatus.FAILED,
        collection_gaps=[
            CollectionGap(
                resource="honeypot", reason=LONG_REASON, required_permission=None
            )
        ],
    )
    _use_fake(monkeypatch, fake)
    result = runner.invoke(app, ["run", "honeypot", "/tmp/honey.md"])
    assert result.exit_code != 0
    assert "…" not in result.stdout
    flattened = _flatten_table(result.stdout)
    for fragment in ("kernel tracing facility", "root-owned", "sudo macfk run honeypot"):
        assert fragment in flattened, flattened


def test_ensure_root_message_explains_why() -> None:
    from modules.honeypot.collector import ensure_root

    ok, message = ensure_root()
    if not ok:
        assert "kernel tracing facility" in message
        assert "root-owned" in message
        assert "sudo macfk run honeypot" in message
