"""Detection logic for SystemProfiler.

Declarative, versioned YAML rules under ``rules/hardening/`` scoped to
``system_profiler`` are evaluated by the shared
:class:`core.detection.engine.DetectionEngine`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from core.detection.engine import DetectionEngine

RULES_DIR = Path(__file__).resolve().parents[2] / "rules" / "hardening"


def run_detections(observations: list[dict[str, Any]]) -> list[Any]:
    engine = DetectionEngine(RULES_DIR)
    findings: list[Any] = []
    for observation in observations:
        findings.extend(engine.evaluate(observation))
    return findings
