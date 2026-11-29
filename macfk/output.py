"""Human-first output layer for the ``macfk`` CLI.

Design contract
---------------
* **table** (default) is for humans; ``--json`` / ``--csv`` / ``--plain`` are
  for scripts. Machine formats are always opt-in.
* **Data** goes to stdout; **status** (headers, summaries, progress, errors)
  goes to stderr. ``macfk <cmd> --json`` therefore produces pure JSON on
  stdout, safe to pipe into ``jq``.
* Severity / health / status are encoded with an **icon and a label**; colour
  is supplementary, never the only signal (same rule as the TUI palette).
* ``--no-color``, ``NO_COLOR``, ``TERM=dumb`` and non-TTY output suppress ANSI
  styling.
"""

from __future__ import annotations

import csv
import io
import json
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from macfk.design import (
    AMBER,
    GUMMY_PINK,
    GUMMY_RED,
    PHOSPHOR,
    SEVERITY_ICONS,
    TEXT_MUTED,
)

OK = "✓"
WARN = "~"
FAIL = "✗"
UNKNOWN = "?"


class OutputFormat(str, Enum):
    """Supported output formats."""

    TABLE = "table"
    JSON = "json"
    CSV = "csv"
    PLAIN = "plain"


@dataclass
class OutputConfig:
    """Global output options, parsed once by :class:`macfk.cli.MacfkGroup`."""

    fmt: OutputFormat = OutputFormat.TABLE
    color: bool = True
    quiet: bool = False
    verbose: bool = False

    def effective_color(self) -> bool:
        """Honor standard no-colour conventions in addition to --no-color."""
        return (
            self.color
            and "NO_COLOR" not in os.environ
            and os.environ.get("TERM") != "dumb"
        )


@dataclass(frozen=True)
class Column:
    """One output column, with optional table-only formatting and colouring."""

    key: str
    header: str
    width: int | None = None
    style: str | None = None
    fmt: Callable[[Any], str] | None = None
    tone: Callable[[Any], str | None] | None = None
    csv_fmt: Callable[[Any], str] | None = None


# --------------------------------------------------------------------- formatters


def plain(value: Any) -> str:
    """Stable, markup-free string for a value of any shape."""
    value = _value(value)
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, tuple, set)):
        return ", ".join(str(item) for item in value)
    if isinstance(value, Mapping):
        return ", ".join(f"{key}={item}" for key, item in value.items())
    return str(value)


def yes_no(value: Any) -> str:
    return f"{OK} yes" if value else f"{FAIL} no"


def yes_no_tone(value: Any) -> str:
    return PHOSPHOR if value else GUMMY_RED


_SEVERITY_ICONS = {key: icon for key, (icon, _tone) in SEVERITY_ICONS.items()}
_SEVERITY_TONES = {key: tone for key, (_icon, tone) in SEVERITY_ICONS.items()}
_STATUS_ICONS = {
    "success": OK,
    "partial": WARN,
    "failed": FAIL,
    "skipped": "-",
    "unsupported": "?",
    "new": "·",
    "open": "·",
    "resolved": OK,
}
_STATUS_TONES = {
    "success": PHOSPHOR,
    "partial": AMBER,
    "failed": GUMMY_RED,
    "skipped": TEXT_MUTED,
    "unsupported": TEXT_MUTED,
    "valid": PHOSPHOR,
    "invalid": GUMMY_RED,
    "ok": PHOSPHOR,
    "error": GUMMY_RED,
    "healthy": PHOSPHOR,
    "unhealthy": GUMMY_RED,
    "granted": PHOSPHOR,
    "missing": GUMMY_RED,
    "new": TEXT_MUTED,
    "open": TEXT_MUTED,
    "resolved": PHOSPHOR,
}
_STATUS_ICONS.update(
    {
        "valid": OK,
        "invalid": FAIL,
        "ok": OK,
        "error": FAIL,
        "healthy": OK,
        "unhealthy": FAIL,
        "granted": OK,
        "missing": FAIL,
    }
)


def _value(value: Any) -> Any:
    """Unwrap an enum so tables show HIGH, not Severity.HIGH."""
    return value.value if isinstance(value, Enum) else value


def severity(value: Any) -> str:
    key = str(_value(value)).lower()
    return f"{_SEVERITY_ICONS.get(key, UNKNOWN)} {key.upper()}"


def severity_tone(value: Any) -> str:
    return _SEVERITY_TONES.get(str(_value(value)).lower(), TEXT_MUTED)


def status(value: Any) -> str:
    key = str(_value(value)).lower()
    return f"{_STATUS_ICONS.get(key, UNKNOWN)} {key.upper()}"


def status_tone(value: Any) -> str:
    return _STATUS_TONES.get(str(_value(value)).lower(), TEXT_MUTED)


def short(value: Any, length: int = 12) -> str:
    text = str(_value(value) or "")
    return text if len(text) <= length else f"{text[:length]}…"


def human_size(value: Any) -> str:
    try:
        size = int(value)
    except (TypeError, ValueError):
        return plain(value)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return plain(value)


# --------------------------------------------------------------------- renderer


class Renderer:
    """Renders data to stdout and status to stderr in the selected format."""

    def __init__(self, config: OutputConfig | None = None) -> None:
        self.config = config or OutputConfig()
        no_color = not self.config.effective_color()
        # markup=False: values such as "[INFO]" must never be parsed as markup.
        self._out = Console(no_color=no_color, highlight=False, markup=False)
        self._err = Console(
            no_color=no_color,
            highlight=False,
            markup=False,
            stderr=True,
        )

    # ---- data (stdout) ----------------------------------------------------

    def json(self, payload: Any) -> None:
        """Emit machine-readable JSON. No decoration, ever.

        Written directly to the underlying stream: Rich Console would wrap
        long lines at console width, inserting control characters that break
        the JSON.
        """
        text = json.dumps(payload, indent=2, sort_keys=True, default=str)
        stream = self._out.file
        stream.write(text + "\n")
        stream.flush()

    def raw(self, text: str) -> None:
        """Emit already-formatted text (e.g. an exported report) verbatim."""
        self._out.print(text, end="" if text.endswith("\n") else "\n")

    def rows(
        self,
        rows: Sequence[Mapping[str, Any]],
        columns: Sequence[Column],
        *,
        title: str | None = None,
        caption: str | None = None,
    ) -> None:
        """Emit tabular data in the configured format."""
        if self.config.fmt is OutputFormat.JSON:
            self.json([dict(row) for row in rows])
            return
        if self.config.fmt in (OutputFormat.CSV, OutputFormat.PLAIN):
            self._delimited(rows, columns)
            return

        table = Table(
            title=title,
            caption=caption,
            box=box.ROUNDED,
            border_style=GUMMY_PINK,
            header_style=f"bold {PHOSPHOR}",
            show_lines=False,
            pad_edge=False,
        )
        for column in columns:
            table.add_column(
                column.header,
                style=column.style,
                max_width=column.width,
                overflow="ellipsis",
                no_wrap=column.width is not None,
            )
        for row in rows:
            cells: list[Text] = []
            for column in columns:
                value = row.get(column.key)
                text = column.fmt(value) if column.fmt else plain(value)
                if (
                    not self.config.verbose
                    and column.width
                    and len(text) > column.width
                ):
                    text = f"{text[: column.width - 1]}…"
                style = column.tone(value) if column.tone else column.style
                cells.append(Text(text, style=style) if style else Text(text))
            table.add_row(*cells)
        self._out.print(table)

    def mapping(
        self,
        data: Mapping[str, Any],
        *,
        title: str | None = None,
    ) -> None:
        """Emit a flat key/value view of ``data``."""
        if self.config.fmt is OutputFormat.JSON:
            self.json(dict(data))
            return
        rows = [{"field": key, "value": value} for key, value in data.items()]
        self.rows(
            rows,
            [
                Column("field", "FIELD", width=28, style=PHOSPHOR),
                Column("value", "VALUE", width=72),
            ],
            title=title,
        )

    def _delimited(
        self,
        rows: Sequence[Mapping[str, Any]],
        columns: Sequence[Column],
    ) -> None:
        if self.config.fmt is OutputFormat.CSV:
            buffer = io.StringIO()
            writer = csv.writer(buffer, lineterminator="\n")
            writer.writerow([column.header for column in columns])
            for row in rows:
                writer.writerow(
                    [
                        (column.csv_fmt or plain)(row.get(column.key))
                        for column in columns
                    ]
                )
            self._out.print(buffer.getvalue(), end="")
        else:  # plain: tab-separated, unambiguous for shell tools
            # Write directly to the underlying stream: Rich Console.expand
            # tabs to spaces, which would destroy the column separation.
            stream = self._out.file
            lines = ["\t".join(column.header for column in columns)]
            for row in rows:
                lines.append(
                    "\t".join(
                        str((column.csv_fmt or plain)(row.get(column.key)))
                        for column in columns
                    ).rstrip()
                )
            stream.write("\n".join(lines) + "\n")
            stream.flush()

    # ---- status (stderr) --------------------------------------------------

    def header(self, text: str) -> None:
        if not self.config.quiet:
            self._err.print(Text(f"▸ {text}", style=f"bold {PHOSPHOR}"))

    def summary(self, text: str, tone: str | None = None) -> None:
        if not self.config.quiet:
            self._err.print(Text(f"  {text}", style=tone or TEXT_MUTED))

    def progress(self, text: str) -> None:
        if not self.config.quiet:
            self._err.print(Text(f"  … {text}", style=AMBER))

    def success(self, text: str) -> None:
        if not self.config.quiet:
            self._err.print(Text(f"{OK} {text}", style=PHOSPHOR))

    def warning(self, text: str) -> None:
        if not self.config.quiet:
            self._err.print(Text(f"{WARN} {text}", style=AMBER))

    def error(self, text: str) -> None:
        self._err.print(Text(f"{FAIL} {text}", style=GUMMY_RED))

    def blank(self) -> None:
        if not self.config.quiet:
            self._err.print()


__all__ = [
    "AMBER",
    "FAIL",
    "OK",
    "PHOSPHOR",
    "WARN",
    "Column",
    "OutputConfig",
    "OutputFormat",
    "Renderer",
    "human_size",
    "plain",
    "severity",
    "severity_tone",
    "short",
    "status",
    "status_tone",
    "yes_no",
    "yes_no_tone",
]
