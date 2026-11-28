"""ClamAV integration adapter for MacSOC (agent-05).

ClamAV is an *optional* malware-signature scanner. The adapter detects the
``clamscan`` binary at runtime, scans individual files, and reports graceful
unavailability when ClamAV is missing — never a crash. Unknown binaries are
never executed: only the validated ``clamscan`` binary found on ``PATH`` is
invoked, with argument arrays only.

Security rules:
- Subprocess execution uses argument arrays (never shell=True).
- Only files explicitly requested are scanned; no automatic scanning.
- Missing tool → graceful unavailability.
- No uploaded files; scan results are never sent anywhere.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from core.execution.subprocess_runner import run_command

DEFAULT_TIMEOUT = 30.0


class ClamavAdapter:
    """Optional ClamAV signature-scanning integration."""

    TOOL = "clamscan"

    def __init__(self, binary: str | None = None):
        self._binary = binary or shutil.which("clamscan")

    # ------------------------------------------------------------------ detection

    def is_installed(self) -> bool:
        return self._binary is not None

    def get_version(self) -> str | None:
        if not self.is_installed():
            return None
        try:
            result = run_command(
                [self._binary, "--version"], timeout=DEFAULT_TIMEOUT, max_output=4096
            )
            if result.exit_code == 0 and result.stdout.strip():
                return result.stdout.strip().splitlines()[0].strip()
        except Exception:
            return None
        return None

    def check_license(self) -> dict[str, Any]:
        return {
            "license": "GPL-2.0-only",
            "compatible": True,
            "note": "ClamAV is GPL-2.0-only; it is an optional runtime dependency, not linked into MacSOC.",
        }

    def check_output_compatibility(self) -> dict[str, Any]:
        return {
            "supported": True,
            "format": "clamscan-text",
            "note": "Infected files produce '<path>: <threat> FOUND'; clean files produce '<path>: OK'.",
        }

    # ------------------------------------------------------------------ scanning

    def scan_file(self, path: str | Path) -> dict[str, Any]:
        """Scan one file with clamscan.

        Returns a dict with keys ``scanned``, ``threat`` (str or None), and
        ``error`` (None on success). When ClamAV is unavailable, ``scanned`` is
        False and ``error`` explains why.
        """
        path = Path(path)
        if not self.is_installed():
            return {
                "scanned": False,
                "threat": None,
                "error": "clamscan not installed (ClamAV is optional)",
            }
        if not path.is_file():
            return {
                "scanned": False,
                "threat": None,
                "error": f"not a regular file: {path}",
            }

        try:
            result = run_command(
                [self._binary, "--stdout", "--disable-summary", str(path)],
                timeout=DEFAULT_TIMEOUT,
                max_output=65536,
            )
        except Exception as exc:
            return {"scanned": False, "threat": None, "error": str(exc)}

        if result.error:
            return {"scanned": False, "threat": None, "error": result.error}

        # Exit codes: 0 = no virus, 1 = virus found, 2 = error.
        if result.exit_code == 2:
            return {
                "scanned": False,
                "threat": None,
                "error": f"clamscan error (exit 2): {(result.stderr or result.stdout).strip()}",
            }

        threat = self._parse_threat(result.stdout)
        return {
            "scanned": True,
            "threat": threat,
            "error": None,
        }

    @staticmethod
    def _parse_threat(stdout: str) -> str | None:
        # clamscan --stdout prints "<path>: <threat> FOUND" on infection,
        # "<path>: OK" when clean.
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            if " FOUND" in line:
                threat = line.split(" FOUND", 1)[0]
                if ":" in threat:
                    return threat.split(":", 1)[1].strip()
                return threat.strip()
        return None

    def collect(self) -> dict[str, Any]:
        """Integration-style summary."""
        return {
            "tool": self.TOOL,
            "available": self.is_installed(),
            "version": self.get_version(),
            "license": self.check_license(),
            "output_compatibility": self.check_output_compatibility(),
            "error": None if self.is_installed() else "clamscan not installed",
        }
