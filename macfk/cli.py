"""``macfk`` — one command to control the MacSOC project.

Bare ``macfk`` (and ``macfk tui``) launches the Textual workbench. Every other
operation is a subcommand so the entire project is reachable from one binary::

    macfk modules                 # discover / list investigation modules
    macfk run <module-id>         # run one module, print a ModuleResult as JSON
    macfk validate                # validate all manifests against the frozen schema
    macfk doctor                  # health check (modules, DB integrity, permissions)
    macfk findings                # list stored/managed findings
    macfk evidence                # list collected evidence
    macfk reports                 # list report types or export one
    macfk config                  # show effective paths and settings

All commands are read-only by default. No command performs remediation,
blocking, deletion, or credential storage. Discovery is synthetic-fixture safe;
``run`` executes only a named module through the shared core APIs.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import typer

from macfk import __version__
from macfk.design import AMBER, GUMMY_RED, PHOSPHOR, TEXT_MUTED

app = typer.Typer(
    name="macfk",
    help="MacSOC — modular macOS blue-team & DFIR workbench.",
    no_args_is_help=False,
    add_completion=False,
)

DEFAULT_MODULES_DIR = "modules"
DEFAULT_DB = "macsoc.db"


def _echo(data: Any, *, as_json: bool = True) -> None:
    if as_json:
        typer.echo(json.dumps(data, indent=2, sort_keys=True, default=str))
    elif isinstance(data, str):
        typer.echo(data)
    else:
        typer.echo(str(data))


def _fail(message: str, code: int = 1) -> None:
    typer.secho(message, fg="red", err=True)
    raise typer.Exit(code=code)


def _core(modules_dir: str = DEFAULT_MODULES_DIR, db_path: str = DEFAULT_DB) -> Any:
    from apps.workbench.api.protocol import MacSOCCoreAPI

    return MacSOCCoreAPI(modules_dir=modules_dir, db_path=db_path)


# --------------------------------------------------------------------------- TUI


@app.command()
def tui(
    modules_dir: str = DEFAULT_MODULES_DIR,
    db_path: str = DEFAULT_DB,
) -> None:
    """Launch the keyboard-driven Textual workbench."""
    from apps.workbench.app import MacSOCApp
    from apps.workbench.main import build_state

    MacSOCApp(state=build_state(modules_dir=modules_dir, db_path=db_path)).run()


# --------------------------------------------------------------------------- modules


@app.command("modules")
@app.command("list")
def modules(
    modules_dir: str = DEFAULT_MODULES_DIR,
    db_path: str = DEFAULT_DB,
) -> None:
    """List discovered modules and their preflight status."""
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
    _echo(rows)


@app.command()
def run(
    module_id: str,
    modules_dir: str = DEFAULT_MODULES_DIR,
    db_path: str = DEFAULT_DB,
) -> None:
    """Run one module by id and print its ModuleResult as JSON."""
    from core.execution.engine import ExecutionEngine
    from core.module_manager.manager import ModuleManager
    from core.permissions.context import PermissionContext

    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    manager.discover(modules_dir)
    descriptor = manager.get(module_id)
    if descriptor is None:
        _fail(f"unknown module {module_id!r}")
    if not descriptor.healthy:
        _fail(f"module {module_id!r} is unhealthy: {'; '.join(descriptor.issues)}")

    result = asyncio.run(
        manager.run(
            module_id,
            context={
                "module_id": module_id,
                "module_version": descriptor.manifest.version,
            },
        )
    )
    _echo(result.model_dump())


# --------------------------------------------------------------------------- validate


@app.command()
def validate(modules_dir: str = DEFAULT_MODULES_DIR) -> None:
    """Validate every module manifest against the frozen JSON schema."""
    from core.contracts.manifest_loader import load_manifest

    root = Path(modules_dir)
    results: list[dict[str, Any]] = []
    invalid = 0
    for manifest_path in sorted(root.glob("*/manifest.yaml")):
        try:
            load_manifest(manifest_path)
            status, detail = "valid", ""
        except Exception as exc:
            status, detail = "invalid", f"{type(exc).__name__}: {exc}"
            invalid += 1
        results.append(
            {"module": manifest_path.parent.name, "status": status, "detail": detail}
        )
    if not results:
        _fail(f"no manifests found under {modules_dir!r}")
    _echo(results)
    if invalid:
        typer.secho(f"{invalid} manifest(s) invalid", fg="red", err=True)
        raise typer.Exit(code=2)


# --------------------------------------------------------------------------- doctor


@app.command()
def doctor(
    modules_dir: str = DEFAULT_MODULES_DIR,
    db_path: str = DEFAULT_DB,
) -> None:
    """Health check: module discovery, DB integrity, permission snapshot."""
    core = _core(modules_dir, db_path)
    from core.storage.database import Database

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
    health["permissions"] = core.permission_snapshot()
    _echo(health)


# --------------------------------------------------------------------------- findings / evidence / reports


@app.command()
def findings(
    severity: str | None = None,
    module: str | None = None,
    search: str | None = None,
    db_path: str = DEFAULT_DB,
) -> None:
    """List findings with optional severity / module / text filters."""
    rows = _core(db_path=db_path).list_findings(
        severity=severity, module_id=module, search=search
    )
    _echo([f.model_dump() if hasattr(f, "model_dump") else f for f in rows])


@app.command()
def evidence(
    source: str | None = None,
    db_path: str = DEFAULT_DB,
) -> None:
    """List collected evidence (read-only)."""
    rows = _core(db_path=db_path).list_evidence(source=source)
    _echo([e.model_dump() if hasattr(e, "model_dump") else e for e in rows])


@app.command()
def reports(
    report_type: str | None = typer.Argument(
        None, help="Report type id; omit to list available types"
    ),
    output: str | None = typer.Option(None, "--output", "-o", help="Write report here"),
    db_path: str = DEFAULT_DB,
) -> None:
    """List report types, or build/export one by id."""
    core = _core(db_path=db_path)
    types = core.report_types()
    if report_type is None:
        _echo(types)
        return
    if report_type not in types:
        _fail(f"unknown report type {report_type!r}; available: {', '.join(types)}")
    payload = asyncio.run(
        core.build_report(report_type, core.REPORT_TITLES.get(report_type, report_type))
    )
    text = payload.decode("utf-8", errors="replace")
    if output:
        Path(output).write_bytes(payload)
        typer.secho(f"wrote {output}", fg="green")
    else:
        typer.echo(text)


# --------------------------------------------------------------------------- config / version


@app.command()
def config() -> None:
    """Show effective paths and defaults (no secrets)."""
    _echo(
        {
            "version": __version__,
            "modules_dir": DEFAULT_MODULES_DIR,
            "default_db": DEFAULT_DB,
            "palette": {
                "background": "#0f0d0a",
                "accent": AMBER,
                "success": PHOSPHOR,
                "error": GUMMY_RED,
                "muted": TEXT_MUTED,
            },
        }
    )


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"macfk {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main_callback(
    ctx: typer.Context,
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True
    ),
) -> None:
    """Bare ``macfk`` launches the TUI."""
    if ctx.invoked_subcommand is None:
        tui()


def main() -> None:
    """Console-script entry point."""
    app()


if __name__ == "__main__":
    main()
