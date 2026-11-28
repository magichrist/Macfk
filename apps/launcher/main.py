"""MacSOC module launcher CLI (T-01-13).

Usage:

    python -m apps.launcher list           # list discoverable modules
    python -m apps.launcher run example_mod  # run a single module by id

Only the requested module is launched — no full scan is required to run one.
"""

from __future__ import annotations

import asyncio
import json

import typer

from core.execution.engine import ExecutionEngine
from core.module_manager.manager import ModuleManager
from core.permissions.context import PermissionContext

app = typer.Typer(
    name="macsoc-launcher",
    help="Launch MacSOC modules by id.",
)

DEFAULT_MODULES_DIR = "modules"


@app.command(name="list")
def list_modules(modules_dir: str = DEFAULT_MODULES_DIR) -> None:
    """List discovered modules and their preflight status."""
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    descriptors = manager.discover(modules_dir)
    if not descriptors:
        typer.echo(f"No modules found in {modules_dir!r}")
        return
    typer.echo(f"{'ID':<32} {'VERSION':<12} {'STATUS'}")
    for descriptor in sorted(descriptors, key=lambda d: d.module_id):
        status = "healthy" if descriptor.healthy else "unhealthy"
        typer.echo(
            f"{descriptor.module_id:<32} {descriptor.manifest.version:<12} {status}"
        )
        for issue in descriptor.issues:
            typer.echo(f"  - {issue}")


@app.command()
def run(
    module_id: str,
    modules_dir: str = DEFAULT_MODULES_DIR,
) -> None:
    """Run a single module by id and print its ModuleResult as JSON."""
    manager = ModuleManager(ExecutionEngine(), PermissionContext())
    manager.discover(modules_dir)
    descriptor = manager.get(module_id)
    if descriptor is None:
        typer.echo(f"unknown module {module_id!r}", err=True)
        raise typer.Exit(code=1)

    result = asyncio.run(
        manager.run(
            module_id,
            context={
                "module_id": module_id,
                "module_version": descriptor.manifest.version,
            },
        )
    )
    typer.echo(json.dumps(result.model_dump(), indent=2, sort_keys=True, default=str))


if __name__ == "__main__":
    app()
