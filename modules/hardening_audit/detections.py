"""Detection logic for HardeningAudit.

Declarative, versioned YAML rules under ``rules/hardening/`` are evaluated by
the shared :class:`core.detection.engine.DetectionEngine`. Rule conditions
match on ``attributes.check`` and ``attributes.enabled``; an ``enabled`` value
of ``None`` (check could not run) produces no finding — an incomplete check is
reported as a collection gap, never as secure.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from core.contracts import Observation  # noqa: F401  (kept for symmetry with rule inputs)
from core.detection.engine import DetectionEngine

RULES_DIR = Path(__file__).resolve().parents[2] / "rules" / "hardening"


def run_detections(observations: list[dict[str, Any]]) -> list[Any]:
    engine = DetectionEngine(RULES_DIR)
    findings: list[Any] = []
    for observation in observations:
        findings.extend(engine.evaluate(observation))
    return findings
