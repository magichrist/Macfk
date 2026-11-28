"""PersistenceHunter detection runner.

Evaluates observations against the declarative, versioned YAML rules under
``rules/persistence/`` using the shared
:class:`core.detection.engine.DetectionEngine`. Rules are pure data — no
executable Python is ever loaded from rule files.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from core.contracts import Finding, Observation
from core.detection.engine import DetectionEngine

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = REPO_ROOT / "rules" / "persistence"


class PersistenceDetections:
    """Evaluate PersistenceHunter observations against persistence rules."""

    def __init__(self, rules_dir: str | Path | None = None, strict: bool = False):
        self._rules_dir = Path(rules_dir) if rules_dir is not None else RULES_DIR
        self._engine: DetectionEngine | None = None
        self._load_error: str | None = None
        self._load(strict=strict)

    def _load(self, *, strict: bool) -> None:
        try:
            self._engine = DetectionEngine(self._rules_dir, strict=strict)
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

    def evaluate(self, observation: Observation | dict[str, Any]) -> list[Finding]:
        """Evaluate one observation and return any new findings."""
        warnings: list[str] = []
        if self._engine is None:
            warnings.append(
                f"persistence detection rules unavailable: {self._load_error or 'unknown error'}"
            )
            return []
        try:
            return self._engine.evaluate(observation)
        except Exception as exc:
            warnings.append(f"detection evaluation failed: {type(exc).__name__}: {exc}")
            return []

    def evaluate_many(
        self, observations: list[Observation | dict[str, Any]]
    ) -> list[Finding]:
        """Evaluate many observations and return all new findings."""
        findings: list[Finding] = []
        for observation in observations:
            findings.extend(self.evaluate(observation))
        return findings
