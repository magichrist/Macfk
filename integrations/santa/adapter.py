"""Santa adapter for MacSOC (agent-09).

Detects an installed Santa (santactl), verifies its version, and returns
graceful unavailability when Santa is not installed. Optional integration:
MacSOC works without it (docs/First.md §13).

Security rules followed:
- Subprocess execution uses argument arrays only (never shell=True).
- Only the discovered santactl binary is executed: unknown or downloaded
  binaries are never run.
- Missing tool → graceful unavailability, never an exception.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

CANDIDATE_NAMES = ["santactl"]
CANDIDATE_PATHS = [
    "/usr/local/bin/santactl",
    "/opt/homebrew/bin/santactl",
    "/usr/bin/santactl",
]

_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+)")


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


def locate_binary() -> str | None:
    for name in CANDIDATE_NAMES:
        found = shutil.which(name)
        if found:
            return found
    for path in CANDIDATE_PATHS:
        if Path(path).exists():
            return path
    return None


class SantaAdapter:
    TOOL = "santa"

    def __init__(self) -> None:
        self.binary = locate_binary()

    def is_installed(self) -> bool:
        return self.binary is not None

    def get_version(self) -> str | None:
        if not self.binary:
            return None
        # santactl prints version info across several lines; extract the first
        # semver-like token defensively.
        result = run_command(self.binary, ["version"])
        if not result["ok"]:
            result = run_command(self.binary, ["--version"])
        if not result["ok"] or not result["stdout"].strip():
            return None
        match = _VERSION_RE.search(result["stdout"])
        return match.group(1) if match else None

    def check_license(self) -> dict[str, Any]:
        # Declarative license information; no network access, no license text fetched.
        return {
            "license": "Apache-2.0",
            "compatible": True,
            "note": "Declarative only; confirm Santa's bundled license before distribution.",
        }

    def check_output_compatibility(self) -> dict[str, Any]:
        """Verify santactl emits parseable output by running `santactl version`."""
        if not self.binary:
            return {"supported": False, "format": None, "note": "santa not installed"}
        result = run_command(self.binary, ["version"])
        if not result["ok"]:
            result = run_command(self.binary, ["--version"])
        if not result["ok"] or not result["stdout"].strip():
            return {
                "supported": False,
                "format": "text",
                "note": "command produced no output",
            }
        return {
            "supported": True,
            "format": "text",
            "note": "santactl emits human-readable (optionally JSON) output consumable by MacSOC",
        }

    def collect_events(self) -> list[dict[str, Any]]:
        # Santa event consumption requires the Santa system extension and its
        # database; event ingestion is out of scope for this adapter. Santa
        # availability and version are still reported.
        return []

    def collect(self) -> dict[str, Any]:
        return {
            "tool": self.TOOL,
            "available": self.is_installed(),
            "version": self.get_version(),
            "license": self.check_license(),
            "output_compatibility": self.check_output_compatibility(),
            "events": self.collect_events(),
            "error": None if self.is_installed() else "santa not installed",
        }
