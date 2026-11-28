"""BrowserHunter detection runner.

Evaluates browser observations against declarative YAML rules under
``rules/browser/``. That directory is intentionally not shipped yet: browser
detection rules are owned by another work stream, so the runner degrades
gracefully (no findings, warning recorded, never raises) until rules exist.
Rules are pure data — no executable Python is ever loaded from rule files.
"""

from __future__ import annotations

from pathlib import Path

from core.contracts import Finding, Observation
from core.detection.engine import DetectionEngine

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = REPO_ROOT / "rules" / "browser"


class DetectionRunner:
    """Evaluate observations against BrowserHunter detection rules."""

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

        With no rules directory present, returns an empty finding list and a
        note — never raises.
        """
        warnings: list[str] = []
        if self._engine is None:
            warnings.append(
                "browser detection rules are not defined yet "
                f"({self._rules_dir}); no browser findings produced"
            )
            return [], warnings

        findings: list[Finding] = []
        if not self._engine.candidate_rules("browser_hunter"):
            warnings.append(
                f"browser detection rules are not defined in {self._rules_dir}; "
                "no browser findings produced"
            )
        try:
            findings = self._engine.evaluate_many(observations)
        except Exception as exc:
            warnings.append(f"detection evaluation failed: {type(exc).__name__}: {exc}")
        return findings, warnings
