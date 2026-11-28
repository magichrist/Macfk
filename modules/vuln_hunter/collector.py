"""VulnHunter software inventory collectors (First.md §3 Module 13).

Best-effort, read-only collection of installed software inventory. Tests inject
synthetic fixtures through ``collect(raw_sources=...)``; nothing here depends on
the developer's live Mac. Real host collectors degrade gracefully when tools or
permissions are missing.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

BROWSER_APP_PATHS = {
    "Safari": "/Applications/Safari.app",
    "Google Chrome": "/Applications/Google Chrome.app",
    "Firefox": "/Applications/Firefox.app",
    "Microsoft Edge": "/Applications/Microsoft Edge.app",
    "Brave": "/Applications/Brave Browser.app",
    "Opera": "/Applications/Opera.app",
}


def run_command_array(cmd: list[str], timeout: float = 30.0) -> dict[str, Any]:
    """Run an executable with argument arrays only (never shell=True).

    Validates the executable path, bounds wall-clock time, captures output and
    preserves the exit code. Mirrors the subprocess rules in core.execution.
    """
    exe = Path(cmd[0])
    if not exe.is_absolute() or not exe.exists():
        return {
            "ok": False,
            "returncode": -1,
            "stdout": "",
            "stderr": "executable path not validated",
        }
    try:
        proc = subprocess.run(
            list(cmd), capture_output=True, text=True, timeout=timeout, check=False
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


class InventoryCollector:
    """Collects installed software inventory from the host."""

    # ------------------------------------------------------------------ entry point

    def collect(
        self,
        raw_sources: dict[str, list[dict[str, Any]]] | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Return inventory buckets.

        When ``raw_sources`` is supplied (tests, or an external collector) it is
        returned as-is. Otherwise the host is inspected read-only and
        best-effort: missing tools or permissions yield empty buckets, never
        exceptions.
        """
        if raw_sources is not None:
            return {key: list(value) for key, value in raw_sources.items()}
        return {
            "applications": self._collect_applications(),
            "browsers": self._collect_browsers(),
            "packages": self._collect_packages(),
            "homebrew": self._collect_homebrew(),
            "dev_dependencies": self._collect_dev_dependencies(),
            "libraries": self._collect_libraries(),
        }

    # ------------------------------------------------------------------ real (best-effort) collectors

    def _collect_applications(self) -> list[dict[str, Any]]:
        apps: list[dict[str, Any]] = []
        applications = Path("/Applications")
        if not applications.exists():
            return apps
        try:
            entries = sorted(applications.iterdir())
        except OSError:
            return apps
        for entry in entries:
            if entry.is_dir() and entry.suffix == ".app":
                info = self._read_info_plist(entry)
                apps.append(
                    {
                        "name": info.get("CFBundleName", entry.stem),
                        "version": info.get("CFBundleShortVersionString", "unknown"),
                        "vendor": info.get("CFBundleDeveloperName", "unknown"),
                        "bundle_id": info.get("CFBundleIdentifier", ""),
                        "path": str(entry),
                        "source": "applications",
                        "supported": True,
                    }
                )
        return apps

    def _collect_browsers(self) -> list[dict[str, Any]]:
        browsers: list[dict[str, Any]] = []
        for name, path in BROWSER_APP_PATHS.items():
            app = Path(path)
            if app.is_dir():
                info = self._read_info_plist(app)
                browsers.append(
                    {
                        "name": name,
                        "version": info.get("CFBundleShortVersionString", "unknown"),
                        "vendor": info.get("CFBundleDeveloperName", "unknown"),
                        "path": path,
                        "source": "browser_inventory",
                    }
                )
        return browsers

    def _collect_packages(self) -> list[dict[str, Any]]:
        packages: list[dict[str, Any]] = []
        pip = shutil.which("pip3") or shutil.which("pip")
        if pip is None:
            return packages
        result = run_command_array([pip, "list", "--format=json"], timeout=30)
        if not result["ok"]:
            return packages
        try:
            import json

            for item in json.loads(result["stdout"] or "[]"):
                packages.append(
                    {
                        "name": item.get("name", ""),
                        "version": item.get("version", "unknown"),
                        "manager": "pip",
                        "source": "pip",
                    }
                )
        except Exception:
            return packages
        return packages

    def _collect_homebrew(self) -> list[dict[str, Any]]:
        formulae: list[dict[str, Any]] = []
        brew = shutil.which("brew")
        if brew is None:
            return formulae
        result = run_command_array([brew, "list", "--versions"], timeout=30)
        if not result["ok"]:
            return formulae
        for line in (result["stdout"] or "").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                formulae.append(
                    {
                        "name": parts[0],
                        "version": parts[1],
                        "manager": "homebrew",
                        "source": "homebrew",
                    }
                )
        return formulae

    def _collect_dev_dependencies(self) -> list[dict[str, Any]]:
        # Best-effort manifest scans (package.json, requirements.txt) without
        # executing anything. Kept bounded and read-only; no manifests parsed
        # in this phase so nothing on disk is opened by default.
        return []

    def _collect_libraries(self) -> list[dict[str, Any]]:
        # Vulnerable library identification is driven by advisory matching
        # (VersionMatcher) over normalized observations in this phase; host
        # library introspection can be added later without changing the schema.
        return []

    @staticmethod
    def _read_info_plist(app: Path) -> dict[str, str]:
        """Read CFBundleShortVersionString from an app bundle's Info.plist.

        The plist is only read, never executed. Best-effort: unreadable bundles
        yield an empty info dict.
        """
        plist = app / "Contents" / "Info.plist"
        if not plist.exists():
            return {}
        result = run_command_array(
            ["/usr/bin/defaults", "read", str(plist), "CFBundleShortVersionString"],
            timeout=10,
        )
        if result["ok"] and result["stdout"].strip():
            return {"CFBundleShortVersionString": result["stdout"].strip()}
        return {}
