"""``macfk`` — one command to control the MacSOC project.

Bare ``macfk`` (and ``macfk tui``) launches the Textual workbench. Every other
operation is a subcommand so the entire project is reachable from one binary::

    macfk modules                 # human-readable table (default)
    macfk run <module-id>         # run one module, show a readable summary
    macfk validate                # validate all manifests against the schema
    macfk doctor                  # health check in readable sections
    macfk findings                # list findings (--severity/--module/--search)
    macfk evidence                # list collected evidence (read-only)
    macfk reports                 # list report types or export one
    macfk config                  # effective paths and settings

Output control
--------------
A CLI that only speaks JSON is a library, not a command-line tool. ``macfk``
defaults to readable tables and makes machine formats explicit::

    macfk list                    # table (human)
    macfk list --json             # JSON (scripts / jq) — pure data on stdout
    macfk list -f csv             # CSV
    macfk list --plain            # tab-separated
    macfk --no-color list         # no ANSI styling
    macfk list -q                 # quiet: data only, no headers/summaries
    macfk list -v                 # verbose: full detail columns

Global output flags work **before or after** the subcommand. Status messages
(headers, progress, summaries, errors) always go to stderr, so stdout stays
parseable in every format.

All commands are read-only by default. No command performs remediation,
blocking, deletion, or credential storage.
"""

from __future__ import annotations

import asyncio
import json
from difflib import get_close_matches
from pathlib import Path
from typing import Any

import typer
from typer import Context, Option, Typer
from typer.core import TyperGroup

from macfk import __version__
from macfk.output import (
    Column,
    OutputConfig,
    OutputFormat,
    Renderer,
    human_size,
    plain,
    severity,
    severity_tone,
    short,
    status,
    status_tone,
    yes_no,
    yes_no_tone,
)

DEFAULT_MODULES_DIR = "modules"
DEFAULT_DB = "macsoc.db"

EXIT_ERROR = 1
EXIT_INVALID = 2
EXIT_RUN_FAILED = 3


# ---------------------------------------------------------------------- plumbing


class MacfkGroup(TyperGroup):
    """Group that accepts global output flags before *or* after a subcommand.

    Typer/Click normally only parse group options before the subcommand. Users
    naturally type ``macfk list --json``, so extract the known global flags
    from anywhere in argv, store them on ``ctx.obj``, and let Click parse the
    remainder. The callback still declares the flags so ``--help`` documents
    them; the parsed values there are intentionally unused (ctx.obj wins).
    """

    _FLAGS = {
        "--json": "json",
        "--plain": "plain",
        "--csv": "csv",
        "--no-color": "no_color",
        "--quiet": "quiet",
        "-q": "quiet",
        "--verbose": "verbose",
        "-v": "verbose",
    }
    _VALUE_FLAGS = {"--format", "-f"}

    def parse_args(self, ctx: Context, args: list[str]) -> list[str]:
        config = OutputConfig()
        remaining: list[str] = []
        index = 0
        while index < len(args):
            token = args[index]
            flag = self._FLAGS.get(token)
            if flag == "json":
                config.fmt = OutputFormat.JSON
            elif flag == "plain":
                config.fmt = OutputFormat.PLAIN
            elif flag == "csv":
                config.fmt = OutputFormat.CSV
            elif flag == "no_color":
                config.color = False
            elif flag == "quiet":
                config.quiet = True
            elif flag == "verbose":
                config.verbose = True
            elif token in self._VALUE_FLAGS:
                if index + 1 < len(args):
                    try:
                        config.fmt = OutputFormat(args[index + 1].lower())
                    except ValueError:
                        remaining.extend([token, args[index + 1]])
                    index += 1
                else:
                    remaining.append(token)
            elif token.startswith("--format="):
                try:
                    config.fmt = OutputFormat(token.split("=", 1)[1].lower())
                except ValueError:
                    remaining.append(token)
            else:
                remaining.append(token)
            index += 1
        ctx.obj = config
        return super().parse_args(ctx, remaining)


app = Typer(
    name="macfk",
    help="MacSOC — modular macOS blue-team & DFIR workbench.",
    cls=MacfkGroup,
    no_args_is_help=False,
    add_completion=False,
)


def _out(ctx: Context) -> Renderer:
    """Renderer carried from the group callback, with a safe standalone default."""
    if isinstance(ctx.obj, Renderer):
        return ctx.obj
    if isinstance(ctx.obj, OutputConfig):
        renderer = Renderer(ctx.obj)
        ctx.obj = renderer
        return renderer
    return Renderer()


def _core(modules_dir: str = DEFAULT_MODULES_DIR, db_path: str = DEFAULT_DB) -> Any:
    from apps.workbench.api.protocol import MacSOCCoreAPI

    return MacSOCCoreAPI(modules_dir=modules_dir, db_path=db_path)


def _scalar(value: Any) -> str:
    """Value of a string enum, or the string itself."""
    return getattr(value, "value", str(value))


def _finding_row(data: dict[str, Any]) -> dict[str, Any]:
    """Map a Finding model dump onto the short column names used by tables."""
    return {
        **data,
        "id": data.get("finding_id"),
        "module": data.get("module_id"),
    }


def _fail(out: Renderer, message: str, code: int = EXIT_ERROR) -> None:
    out.error(message)
    raise typer.Exit(code=code)


def _launch_tui(modules_dir: str, db_path: str) -> None:
    from apps.workbench.app import MacSOCApp
    from apps.workbench.main import build_state

    MacSOCApp(state=build_state(modules_dir=modules_dir, db_path=db_path)).run()


# ---------------------------------------------------------------------- columns


def _module_columns(verbose: bool) -> list[Column]:
    columns = [
        Column("id", "MODULE", width=26, style=severity_tone("info")),
        Column("version", "VERSION", width=10),
        Column("healthy", "HEALTH", width=11, fmt=yes_no, tone=yes_no_tone),
        Column("issues", "ISSUES", width=48),
    ]
    if verbose:
        columns.insert(1, Column("name", "NAME", width=28))
        columns.append(Column("permissions_missing", "MISSING PERMISSIONS", width=28))
        columns.append(Column("dependencies_missing", "MISSING DEPS", width=24))
    return columns


VALIDATE_COLUMNS = [
    Column("module", "MODULE", width=26, style=severity_tone("info")),
    Column("status", "STATUS", width=10, fmt=status, tone=status_tone),
    Column("detail", "DETAIL", width=64),
]

FINDING_COLUMNS = [
    Column("id", "ID", width=16, style=severity_tone("info")),
    Column("severity", "SEVERITY", width=11, fmt=severity, tone=severity_tone),
    Column("title", "TITLE", width=46),
    Column("module", "MODULE", width=22),
    Column("status", "STATUS", width=12, fmt=status, tone=status_tone),
    Column("confidence", "CONFIDENCE", width=11),
]

EVIDENCE_COLUMNS = [
    Column("id", "EVIDENCE ID", width=18, style=severity_tone("info")),
    Column("source", "SOURCE", width=22),
    Column("path", "ORIGINAL PATH", width=42),
    Column("size", "SIZE", width=10, fmt=human_size),
    Column("sha256", "SHA-256", width=15, fmt=lambda v: short(v, 12)),
    Column("collected_at", "COLLECTED", width=24),
]

REPORT_COLUMNS = [
    Column("type", "TYPE", width=24, style=severity_tone("info")),
    Column("title", "TITLE", width=48),
]

PERMISSION_COLUMNS = [
    Column("permission", "PERMISSION", width=30),
    Column("granted", "STATUS", width=12, fmt=yes_no, tone=yes_no_tone),
]

MODULE_HEALTH_COLUMNS = [
    Column("id", "MODULE", width=28, style=severity_tone("info")),
    Column("healthy", "HEALTH", width=10, fmt=yes_no, tone=yes_no_tone),
    Column("issues", "ISSUES", width=56),
]


# --------------------------------------------------------------------------- TUI


@app.command()
def tui(
    ctx: Context,
    modules_dir: str = DEFAULT_MODULES_DIR,
    db_path: str = DEFAULT_DB,
) -> None:
    """Launch the keyboard-driven Textual workbench."""
    _launch_tui(modules_dir, db_path)


# --------------------------------------------------------------------------- modules


@app.command("modules")
@app.command("list")
def modules(
    ctx: Context,
    modules_dir: str = DEFAULT_MODULES_DIR,
    db_path: str = DEFAULT_DB,
) -> None:
    """List discovered modules and their preflight status."""
    out = _out(ctx)
    descriptors = _core(modules_dir, db_path).list_modules()
    rows = [
        {
            "id": d.module_id,
            "name": d.name,
            "version": d.version,
            "healthy": d.healthy,
            "status": d.status,
            "issues": list(d.issues or []),
            "permissions_missing": list(d.permissions_missing or []),
            "dependencies_missing": list(d.dependencies or []),
        }
        for d in descriptors
    ]
    healthy = sum(1 for row in rows if row["healthy"])
    tone = severity_tone("info") if healthy == len(rows) else severity_tone("high")
    out.header("Modules")
    out.summary(
        f"{len(rows)} discovered — {healthy} healthy, {len(rows) - healthy} unhealthy",
        tone,
    )
    out.rows(rows, _module_columns(out.config.verbose))


@app.command()
def run(
    ctx: Context,
    module_id: str,
    modules_dir: str = DEFAULT_MODULES_DIR,
    db_path: str = DEFAULT_DB,
) -> None:
    """Run one module by id and report the result (use --json for full data)."""
    from core.execution.engine import ExecutionEngine
    from core.module_manager.manager import ModuleManager
    from core.permissions.context import PermissionContext

    out = _out(ctx)
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    descriptors = manager.discover(modules_dir)
    descriptor = manager.get(module_id)
    if descriptor is None:
        suggestions = get_close_matches(
            module_id, [d.module_id for d in descriptors], n=3
        )
        hint = f" Did you mean: {', '.join(suggestions)}?" if suggestions else ""
        _fail(out, f"unknown module {module_id!r}.{hint}")
    if not descriptor.healthy:
        _fail(
            out,
            f"module {module_id!r} is unhealthy: {'; '.join(descriptor.issues)}",
        )

    out.progress(f"running {module_id}…")
    result = asyncio.run(
        manager.run(
            module_id,
            context={
                "module_id": module_id,
                "module_version": descriptor.manifest.version,
            },
        )
    )
    data = result.model_dump()
    result_status = _scalar(data["status"])

    if out.config.fmt is OutputFormat.JSON:
        out.json(data)
    else:
        out.header(f"Module run: {module_id}")
        out.summary(
            f"{status(result_status)} — "
            f"{len(data['findings'])} finding(s), "
            f"{len(data['observations'])} observation(s), "
            f"{len(data['evidence'])} evidence, "
            f"{len(data['collection_gaps'])} collection gap(s)",
            status_tone(result_status),
        )
        for warning in data["warnings"]:
            out.warning(warning)
        for error in data["errors"]:
            out.error(error)
        if data["findings"]:
            out.rows(
                [_finding_row(finding) for finding in data["findings"]],
                FINDING_COLUMNS
                + (
                    [Column("first_seen", "FIRST SEEN", width=24)]
                    if out.config.verbose
                    else []
                ),
                title="Findings",
            )
    if result_status != "SUCCESS":
        raise typer.Exit(code=EXIT_RUN_FAILED)


# --------------------------------------------------------------------------- validate


@app.command()
def validate(
    ctx: Context,
    modules_dir: str = DEFAULT_MODULES_DIR,
) -> None:
    """Validate every module manifest against the frozen JSON schema."""
    from core.contracts.manifest_loader import load_manifest

    out = _out(ctx)
    root = Path(modules_dir)
    results: list[dict[str, Any]] = []
    invalid = 0
    for manifest_path in sorted(root.glob("*/manifest.yaml")):
        try:
            load_manifest(manifest_path)
            result_status, detail = "valid", ""
        except Exception as exc:
            result_status = "invalid"
            detail = f"{type(exc).__name__}: {exc}"
            invalid += 1
        results.append(
            {
                "module": manifest_path.parent.name,
                "status": result_status,
                "detail": detail,
            }
        )
    if not results:
        _fail(out, f"no manifests found under {modules_dir!r}")

    valid = len(results) - invalid
    out.header("Manifest validation")
    out.summary(
        f"{len(results)} manifests — {valid} valid, {invalid} invalid",
        severity_tone("info") if not invalid else severity_tone("high"),
    )
    out.rows(results, VALIDATE_COLUMNS)
    if invalid:
        out.error(f"{invalid} manifest(s) invalid")
        raise typer.Exit(code=EXIT_INVALID)


# --------------------------------------------------------------------------- doctor


@app.command()
def doctor(
    ctx: Context,
    modules_dir: str = DEFAULT_MODULES_DIR,
    db_path: str = DEFAULT_DB,
) -> None:
    """Health check: module discovery, DB integrity, permission snapshot."""
    from core.storage.database import Database

    out = _out(ctx)
    core = _core(modules_dir, db_path)
    health = dict(core.health())
    db = Database(db_path)
    try:
        health["database"] = db.integrity_check()
    finally:
        db.close()
    health["modules"] = [
        {"id": d.module_id, "healthy": d.healthy, "issues": list(d.issues or [])}
        for d in core.list_modules()
    ]
    permissions = core.permission_snapshot()
    health["permissions"] = permissions

    if out.config.fmt is OutputFormat.JSON:
        out.json(health)
        return

    total = len(health.get("ids", []))
    healthy = health.get("healthy", 0)
    database = health.get("database", {})
    violations = len(database.get("foreign_key_violations", []))

    out.header("MacSOC health")
    out.summary(
        f"modules: {healthy}/{total} healthy",
        severity_tone("info") if healthy == total else severity_tone("high"),
    )
    out.summary(
        f"database: {database.get('integrity', 'unknown')} — "
        f"{violations} foreign key violation(s)"
    )
    out.blank()

    out.header("Permissions")
    out.rows(
        [{"permission": key, "granted": value} for key, value in permissions.items()],
        PERMISSION_COLUMNS,
    )
    out.blank()

    out.header("Modules")
    out.rows(health["modules"], MODULE_HEALTH_COLUMNS)


# --------------------------------------------------------------------------- findings / evidence


@app.command()
def findings(
    ctx: Context,
    finding_id: str | None = typer.Argument(
        None, help="Show full detail for one finding id"
    ),
    severity_filter: str | None = Option(
        None, "--severity", "-s", help="Filter by severity (INFO…CRITICAL)"
    ),
    module: str | None = Option(None, "--module", "-m", help="Filter by module id"),
    search: str | None = Option(None, "--search", help="Free-text search"),
    limit: int = Option(50, "--limit", "-n", min=0, help="Max rows; 0 = all"),
    db_path: str = DEFAULT_DB,
) -> None:
    """List findings, or inspect one by id (read-only)."""
    out = _out(ctx)
    core = _core(db_path=db_path)
    rows = [
        f.model_dump() if hasattr(f, "model_dump") else dict(f)
        for f in core.list_findings(
            severity=severity_filter, module_id=module, search=search
        )
    ]

    if finding_id is not None:
        match = next(
            (row for row in rows if _scalar(row.get("finding_id")) == finding_id),
            None,
        )
        if match is None:
            _fail(out, f"unknown finding {finding_id!r}")
        if out.config.fmt is OutputFormat.JSON:
            out.json(match)
        else:
            out.header(f"Finding: {finding_id}")
            out.mapping({key: plain(value) for key, value in match.items()})
        return

    total = len(rows)
    shown = rows if limit == 0 else rows[:limit]
    out.header("Findings")
    suffix = f" — showing {len(shown)} of {total}" if len(shown) < total else ""
    out.summary(f"{total} finding(s){suffix}")
    columns = FINDING_COLUMNS + (
        [Column("first_seen", "FIRST SEEN", width=24)] if out.config.verbose else []
    )
    out.rows([_finding_row(row) for row in shown], columns)


@app.command()
def evidence(
    ctx: Context,
    evidence_id: str | None = typer.Argument(
        None, help="Show full detail for one evidence id"
    ),
    source: str | None = Option(None, "--source", "-s", help="Filter by source"),
    limit: int = Option(50, "--limit", "-n", min=0, help="Max rows; 0 = all"),
    db_path: str = DEFAULT_DB,
) -> None:
    """List collected evidence, or inspect one by id (read-only)."""
    out = _out(ctx)
    core = _core(db_path=db_path)
    items = core.list_evidence(source=source)
    rows = [e.model_dump() if hasattr(e, "model_dump") else dict(e) for e in items]

    if evidence_id is not None:
        match = next(
            (row for row in rows if _scalar(row.get("evidence_id")) == evidence_id),
            None,
        )
        if match is None:
            _fail(out, f"unknown evidence {evidence_id!r}")
        if out.config.fmt is OutputFormat.JSON:
            out.json(match)
        else:
            out.header(f"Evidence: {evidence_id}")
            out.mapping({key: plain(value) for key, value in match.items()})
        return

    total = len(rows)
    shown = rows if limit == 0 else rows[:limit]
    table_rows = [
        {
            "id": row.get("evidence_id"),
            "source": row.get("source"),
            "path": row.get("original_path"),
            "size": row.get("size"),
            "sha256": row.get("sha256"),
            "collected_at": row.get("collected_at"),
        }
        for row in shown
    ]
    out.header("Evidence")
    suffix = (
        f" — showing {len(table_rows)} of {total}" if len(table_rows) < total else ""
    )
    out.summary(f"{total} item(s){suffix}")
    out.rows(table_rows, EVIDENCE_COLUMNS)


# --------------------------------------------------------------------------- reports


@app.command()
def reports(
    ctx: Context,
    report_type: str | None = typer.Argument(
        None, help="Report type id; omit to list available types"
    ),
    output: str | None = Option(None, "--output", "-o", help="Write report to file"),
    db_path: str = DEFAULT_DB,
) -> None:
    """List report types, or build/export one by id."""
    out = _out(ctx)
    core = _core(db_path=db_path)
    types = core.report_types()
    if report_type is None:
        out.header("Report types")
        out.summary(f"{len(types)} available")
        out.rows(
            [
                {"type": name, "title": core.REPORT_TITLES.get(name, "")}
                for name in types
            ],
            REPORT_COLUMNS,
        )
        return
    if report_type not in types:
        _fail(
            out,
            f"unknown report type {report_type!r}; available: {', '.join(types)}",
        )
    payload = asyncio.run(
        core.build_report(report_type, core.REPORT_TITLES.get(report_type, report_type))
    )
    if output:
        Path(output).write_bytes(payload)
        out.success(f"wrote {output}")
    else:
        text = payload.decode("utf-8", errors="replace")
        if out.config.fmt is OutputFormat.JSON:
            try:
                out.json(json.loads(text))
            except (ValueError, TypeError):
                out.raw(text)
        else:
            out.raw(text)


# --------------------------------------------------------------------------- config / version


@app.command()
def config(ctx: Context) -> None:
    """Show effective paths and defaults (no secrets)."""
    out = _out(ctx)
    data = {
        "version": __version__,
        "modules_dir": DEFAULT_MODULES_DIR,
        "default_db": DEFAULT_DB,
        "palette": {
            "background": "#0f0d0a",
            "accent": "#ffb454",
            "success": "#b6ff5c",
            "error": "#ff5c7a",
            "muted": "#cdbb95",
        },
    }
    if out.config.fmt is OutputFormat.JSON:
        out.json(data)
        return
    flat = {
        f"{key}.{subkey}": value
        for key, value in data.items()
        if isinstance(value, dict)
        for subkey, value in value.items()
    }
    flat.update(
        {key: value for key, value in data.items() if not isinstance(value, dict)}
    )
    out.header("Configuration")
    out.mapping(flat)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"macfk {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main_callback(
    ctx: Context,
    version: bool = Option(
        False, "--version", callback=_version_callback, is_eager=True
    ),
) -> None:
    """Bare ``macfk`` launches the TUI.

    Global output flags (--format/--json/--plain/--csv/--no-color/--quiet/--verbose)
    are intercepted by :class:`MacfkGroup` so they work before *or* after the
    subcommand; the parsed :class:`OutputConfig` lives on ``ctx.obj``.
    """
    if ctx.invoked_subcommand is None:
        tui(ctx)


def main() -> None:
    """Console-script entry point."""
    app()


if __name__ == "__main__":
    main()
