"""Objective-See adapter for MacSOC (agent-09).

Detects installed Objective-See tools (KnockKnock, BlockBlock, TaskExplorer),
verifies their versions, and returns graceful unavailability when none is
installed. Optional integration: MacSOC works without it (docs/First.md §13).

Security rules followed:
- Subprocess execution uses argument arrays only (never shell=True).
- Only discovered binaries/plists are read: unknown or downloaded binaries
  are never executed.
- Missing tools → graceful unavailability, never an exception.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

TOOL_NAMES = ["KnockKnock", "BlockBlock", "TaskExplorer"]
APP_PATHS = [
    "/Applications/KnockKnock.app",
    "/Applications/BlockBlock.app",
    "/Applications/TaskExplorer.app",
]
CLI_NAMES = ["knockknock", "blockblock", "taskexplorer"]


def run_command(
    executable: str, args: list[str], timeout: float = 10.0
) -> dict[str, Any]:
    """Run an executable with argument arrays only (never shell=True).

    Only validated, absolute executable paths are accepted: this is how the
    adapter enforces "never execute unknown downloaded binaries".
    """
    exe = Path(executable)
    if not exe.is_absolute() or not exe.exists():
        return {
            "ok": False,
            "returncode": -1,
            "stdout": "",
            "stderr": "executable path not validated",
        }
    try:
        proc = subprocess.run(
            [str(exe), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return {
            "ok": False,
            "returncode": -1,
            "stdout": "",
            "stderr": "executable disappeared at runtime",
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "ok": False,
            "returncode": -1,
            "stdout": exc.stdout or "",
            "stderr": "timeout",
        }
    except OSError as exc:
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": str(exc)}
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def _version_from_info_plist(app_path: Path) -> str | None:
    result = run_command(
        "/usr/bin/defaults",
        [
            "read",
            str(app_path / "Contents" / "Info.plist"),
            "CFBundleShortVersionString",
        ],
    )
    if result["ok"] and result["stdout"].strip():
        return result["stdout"].strip()
    return None


def locate_tools() -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for name in CLI_NAMES:
        binary = shutil.which(name)
        if binary:
            found.append({"name": name, "path": binary, "version": None})
            continue
    for app in APP_PATHS:
        app_path = Path(app)
        if app_path.is_dir():
            version = _version_from_info_plist(app_path)
            found.append(
                {"name": app_path.stem, "path": str(app_path), "version": version}
            )
    return found


class ObjectiveSeeAdapter:
    TOOL = "objective_see"

    def __init__(self) -> None:
        self.tools = locate_tools()

    def is_installed(self) -> bool:
        return len(self.tools) > 0

    def get_version(self) -> str | None:
        for tool in self.tools:
            if tool["version"]:
                return tool["version"]
        return None

    def check_license(self) -> dict[str, Any]:
        # Declarative license information; no network access, no license text fetched.
        return {
            "license": "mixed (per-tool)",
            "compatible": False,
            "note": "Objective-See tools carry mixed licenses; review each tool's license before distribution.",
        }

    def check_output_compatibility(self) -> dict[str, Any]:
        # Objective-See tools are GUI/terminal inventory tools; their output
        # is not parsed automatically by MacSOC. Manual review required.
        return {
            "supported": False,
            "format": None,
            "note": "KnockKnock/BlockBlock/TaskExplorer output is textual/per-tool; no automated parser in MacSOC.",
        }

    def collect_events(self) -> list[dict[str, Any]]:
        # Objective-See tools are not event-stream sources for MacSOC.
        return []

    def collect(self) -> dict[str, Any]:
        return {
            "tool": self.TOOL,
            "available": self.is_installed(),
            "version": self.get_version(),
            "tools": self.tools,
            "license": self.check_license(),
            "output_compatibility": self.check_output_compatibility(),
            "events": self.collect_events(),
            "error": None if self.is_installed() else "no Objective-See tool installed",
        }
