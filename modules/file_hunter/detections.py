"""FileHunter detection runner.

Runs the shared :class:`core.detection.engine.DetectionEngine` against the
module's observations using the declarative YAML rules under
``rules/filesystem/``. Rules are pure data — no executable Python is ever
loaded from rule files.
"""

from __future__ import annotations

from pathlib import Path

from core.contracts import Finding, Observation
from core.detection.engine import DetectionEngine

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = REPO_ROOT / "rules" / "filesystem"


class DetectionRunner:
    """Evaluate observations against FileHunter detection rules."""

    def __init__(self, rules_dir: str | Path | None = None, strict: bool = False):
        self._rules_dir = Path(rules_dir) if rules_dir is not None else RULES_DIR
        self._engine: DetectionEngine | None = None
        self._load_error: str | None = None
        self._load(rules_dir=self._rules_dir, strict=strict)

    def _load(self, *, rules_dir: Path, strict: bool) -> None:
        try:
            self._engine = DetectionEngine(rules_dir, strict=strict)
        except Exception as exc:
            self._engine = None
            self._load_error = f"{type(exc).__name__}: {exc}"

    @property
    def available(self) -> bool:
        return self._engine is not None

    @property
    def load_error(self) -> str | None:
        return self._load_error

    @property
    def rejected_rules(self) -> list[tuple[str, str]]:
        if self._engine is None:
            return []
        return list(self._engine.rejected)

    def run(self, observations: list[Observation]) -> tuple[list[Finding], list[str]]:
        """Evaluate observations and return (findings, warnings).

        When the rule set cannot be loaded, returns an empty finding list and a
        warning describing the gap — never raises.
        """
        warnings: list[str] = []
        if self._engine is None:
            warnings.append(
                f"filesystem detection rules unavailable: {self._load_error or 'unknown error'}"
            )
            return [], warnings

        findings: list[Finding] = []
        try:
            findings = self._engine.evaluate_many(observations)
        except Exception as exc:
            warnings.append(f"detection evaluation failed: {type(exc).__name__}: {exc}")
        return findings, warnings
