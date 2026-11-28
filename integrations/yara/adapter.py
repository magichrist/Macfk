"""YARA integration adapter for MacSOC (agent-05).

Detects YARA availability (the ``yara`` Python binding or the ``yara``
binary), compiles the declarative YARA rules under ``rules/malware/yara/``,
and scans files. YARA is optional: when unavailable the adapter reports
graceful unavailability and never raises.

Security rules:
- Rule files are only read from the bundled ``rules/malware/yara/`` directory.
- No executable code is ever loaded from rule files (YARA rules are pure data).
- Missing tool → graceful unavailability, never a crash.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RULES_DIR = REPO_ROOT / "rules" / "malware" / "yara"


class YaraAdapter:
    """Optional YARA pattern-scanning integration."""

    TOOL = "yara"

    def __init__(self, rules_dir: str | Path | None = None):
        self._rules_dir = (
            Path(rules_dir) if rules_dir is not None else DEFAULT_RULES_DIR
        )
        self._yara = self._import_yara()
        self._binary = shutil.which("yara")

    # ------------------------------------------------------------------ detection

    def _import_yara(self):
        try:
            import yara  # type: ignore

            return yara
        except ImportError:
            return None

    def is_installed(self) -> bool:
        return self._yara is not None or self._binary is not None

    def get_version(self) -> str | None:
        if self._yara is not None:
            return getattr(self._yara, "__version__", None)
        if self._binary is not None:
            try:
                from core.execution.subprocess_runner import run_command

                result = run_command(
                    [self._binary, "--version"], timeout=10.0, max_output=4096
                )
                if result.exit_code == 0 and result.stdout.strip():
                    return result.stdout.strip().splitlines()[0].strip()
            except Exception:
                return None
        return None

    def check_license(self) -> dict[str, Any]:
        return {
            "license": "BSD-3-Clause",
            "compatible": True,
            "note": "YARA is BSD-3-Clause licensed and compatible with MacSOC's MIT license.",
        }

    def check_output_compatibility(self) -> dict[str, Any]:
        return {
            "supported": True,
            "format": "yara-match",
            "note": "YARA match results (rule name, tags, metadata) are parsed into observations.",
        }

    # ------------------------------------------------------------------ scanning

    def _rule_files(self) -> list[Path]:
        if not self._rules_dir.is_dir():
            return []
        return sorted(
            p
            for p in self._rules_dir.iterdir()
            if p.suffix in (".yar", ".yara") and p.is_file()
        )

    def scan_file(self, path: str | Path) -> dict[str, Any]:
        """Scan one file with the bundled YARA rules.

        Returns a dict with keys ``scanned``, ``matches`` (list of dicts), and
        ``error`` (None on success). When YARA is unavailable, ``scanned`` is
        False and ``error`` explains why.
        """
        path = Path(path)
        if not self.is_installed():
            return {
                "scanned": False,
                "matches": [],
                "error": "yara not installed (yara Python binding or yara binary missing)",
            }
        if not path.is_file():
            return {
                "scanned": False,
                "matches": [],
                "error": f"not a regular file: {path}",
            }

        rule_files = self._rule_files()
        if not rule_files:
            return {
                "scanned": False,
                "matches": [],
                "error": f"no YARA rule files found in {self._rules_dir}",
            }

        if self._yara is not None:
            return self._scan_with_module(path, rule_files)
        return self._scan_with_binary(path, rule_files)

    def _scan_with_module(self, path: Path, rule_files: list[Path]) -> dict[str, Any]:
        try:
            sources = {
                str(i): rf.read_text(encoding="utf-8")
                for i, rf in enumerate(rule_files)
            }
            rules = self._yara.compile(sources=sources)
        except Exception as exc:
            return {
                "scanned": False,
                "matches": [],
                "error": f"failed to compile YARA rules: {type(exc).__name__}: {exc}",
            }

        try:
            matches = rules.match(str(path))
        except Exception as exc:
            return {
                "scanned": False,
                "matches": [],
                "error": f"YARA scan failed: {type(exc).__name__}: {exc}",
            }

        return {
            "scanned": True,
            "matches": [
                {
                    "rule": m.rule,
                    "tags": list(m.tags),
                    "meta": dict(m.meta),
                }
                for m in matches
            ],
            "error": None,
        }

    def _scan_with_binary(self, path: Path, rule_files: list[Path]) -> dict[str, Any]:
        # Compile rules to a temporary rules file then invoke the `yara` binary.
        import tempfile

        from core.execution.subprocess_runner import run_command

        try:
            with tempfile.NamedTemporaryFile(
                "w", suffix=".yar", delete=False, encoding="utf-8"
            ) as handle:
                for rf in rule_files:
                    handle.write(rf.read_text(encoding="utf-8"))
                    handle.write("\n")
                compiled = handle.name
        except OSError as exc:
            return {
                "scanned": False,
                "matches": [],
                "error": f"could not write rules: {exc}",
            }
        try:
            result = run_command(
                [self._binary, compiled, str(path)], timeout=30.0, max_output=65536
            )
            if result.error:
                return {"scanned": False, "matches": [], "error": result.error}
            matches = self._parse_binary_output(result.stdout, result.stderr)
            return {"scanned": result.exit_code == 0, "matches": matches, "error": None}
        finally:
            try:
                import os as _os

                _os.unlink(compiled)
            except OSError:
                pass

    @staticmethod
    def _parse_binary_output(stdout: str, stderr: str) -> list[dict[str, Any]]:
        # `yara <rules> <file>` prints one line per match: "rule_name file".
        matches: list[dict[str, Any]] = []
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            rule_name = parts[0]
            matches.append({"rule": rule_name, "tags": [], "meta": {}})
        return matches

    def collect(self) -> dict[str, Any]:
        """Integration-style summary (mirrors other adapter adapters)."""
        return {
            "tool": self.TOOL,
            "available": self.is_installed(),
            "version": self.get_version(),
            "rules_dir": str(self._rules_dir),
            "rule_files": [rf.name for rf in self._rule_files()],
            "license": self.check_license(),
            "output_compatibility": self.check_output_compatibility(),
            "error": None if self.is_installed() else "yara not installed",
        }
