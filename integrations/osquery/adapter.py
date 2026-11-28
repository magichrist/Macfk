"""osquery adapter for MacSOC (agent-09).

Detects an installed osquery, verifies its version, checks JSON output
compatibility, and returns graceful unavailability when osquery is not
installed. Optional integration: MacSOC works without it (docs/First.md §13).

Security rules followed:
- Subprocess execution uses argument arrays only (never shell=True).
- Only the discovered osquery binary is executed: unknown or downloaded
  binaries are never run.
- Missing tool → graceful unavailability, never an exception.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

CANDIDATE_NAMES = ["osqueryi", "osqueryd"]
CANDIDATE_PATHS = [
    "/usr/local/bin/osqueryi",
    "/opt/homebrew/bin/osqueryi",
    "/usr/bin/osqueryi",
]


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


class OsqueryAdapter:
    TOOL = "osquery"

    def __init__(self) -> None:
        self.binary = locate_binary()

    def is_installed(self) -> bool:
        return self.binary is not None

    def get_version(self) -> str | None:
        if not self.binary:
            return None
        result = run_command(self.binary, ["--version"])
        if not result["ok"]:
            return None
        return result["stdout"].strip() or None

    def check_license(self) -> dict[str, Any]:
        # Declarative license information; no network access, no license text fetched.
        return {
            "license": "GPLv2",
            "compatible": True,
            "note": "Declarative only; confirm the bundled osquery build's license before distribution.",
        }

    def check_output_compatibility(self) -> dict[str, Any]:
        """Verify osquery really emits parseable JSON by running a trivial query."""
        if not self.binary:
            return {"supported": False, "format": None, "note": "osquery not installed"}
        result = run_command(self.binary, ["--json", "SELECT 1 AS one;"])
        if not result["ok"] or not result["stdout"].strip():
            return {
                "supported": False,
                "format": "json",
                "note": "query failed or produced no output",
            }
        try:
            json.loads(result["stdout"])
        except json.JSONDecodeError:
            return {
                "supported": False,
                "format": "json",
                "note": "output is not valid JSON",
            }
        return {
            "supported": True,
            "format": "json",
            "note": "osquery --json output parses as JSON",
        }

    def collect_events(self) -> list[dict[str, Any]]:
        if not self.binary:
            return []
        result = run_command(
            self.binary, ["--json", "SELECT pid, name, path FROM processes LIMIT 5;"]
        )
        if not result["ok"] or not result["stdout"].strip():
            return []
        try:
            rows = json.loads(result["stdout"])
        except json.JSONDecodeError:
            return []
        if not isinstance(rows, list):
            return []
        events: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            events.append(
                {
                    "event_type": "osquery_process",
                    "process_identity": {
                        "pid": row.get("pid"),
                        "name": row.get("name"),
                        "path": row.get("path"),
                    },
                    "object_identity": {"path": row.get("path")},
                    "event_source": "osquery",
                }
            )
        return events

    def collect(self) -> dict[str, Any]:
        return {
            "tool": self.TOOL,
            "available": self.is_installed(),
            "version": self.get_version(),
            "license": self.check_license(),
            "output_compatibility": self.check_output_compatibility(),
            "events": self.collect_events(),
            "error": None if self.is_installed() else "osquery not installed",
        }
