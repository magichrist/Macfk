"""Detection logic for ExtensionHunter.

Declarative YAML rules under ``rules/hardening/`` scoped to
``extension_hunter`` are evaluated by the shared
:class:`core.detection.engine.DetectionEngine`. Python cross-checks handle
state that spans configuration (trusted teams).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from core.contracts import Confidence, Finding, Severity
from core.detection.engine import DetectionEngine

RULES_DIR = Path(__file__).resolve().parents[2] / "rules" / "hardening"
CONFIG_PATH = Path(__file__).resolve().parent / "config.yaml"


def _load_config() -> dict[str, Any]:
    try:
        data = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def _new_finding(
    rule_id: str,
    title: str,
    description: str,
    severity: Severity,
    confidence: Confidence,
    observation: dict[str, Any],
) -> Finding:
    observation.get("attributes", {}) or {}
    return Finding(
        finding_id=uuid.uuid4().hex,
        rule_id=rule_id,
        module_id="extension_hunter",
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        status="new",
        first_seen=datetime.now(UTC).isoformat(),
        last_seen=datetime.now(UTC).isoformat(),
        related_observations=[observation.get("observation_id", "")],
        evidence_references=(
            [observation.get("evidence_reference")]
            if observation.get("evidence_reference")
            else []
        ),
        explanation=description,
        recommended_actions=[
            "Verify the extension publisher and Team ID",
            "Confirm the extension was intentionally installed/approved",
            "Review System Settings > Login Items & Extensions",
        ],
        references=["https://developer.apple.com/documentation/systemextensions"],
    )


def run_detections(
    observations: list[dict[str, Any]], trusted_teams: list[str] | None = None
) -> list[Finding]:
    """Evaluate observations against YAML rules plus trusted-team cross-checks."""
    findings: list[Finding] = []
    engine = DetectionEngine(RULES_DIR)
    for observation in observations:
        findings.extend(engine.evaluate(observation))

    trusted = set(trusted_teams or _load_config().get("trusted_teams", []))

    for observation in observations:
        attributes = observation.get("attributes", {}) or {}
        if attributes.get("is_apple"):
            continue  # Apple components are allowlisted
        bundle_id = attributes.get("bundle_id") or "unknown"
        team_id = attributes.get("team_id")
        object_type = attributes.get("type") or "extension"

        # Unsigned third-party extensions (YAML rule EXT-001 already covers
        # system extensions; this keeps kernel extensions covered too).
        if attributes.get("signed") is False:
            findings.append(
                _new_finding(
                    "EXT-PY-001",
                    "Unsigned third-party extension",
                    (
                        f"Extension {bundle_id} ({object_type}) is not code-signed "
                        "or its signature could not be verified. This is a "
                        "finding, not a fact of compromise: unsigned extensions "
                        "can be legitimate but warrant publisher verification."
                    ),
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    observation,
                )
            )
            continue

        # Third-party kernel extensions require explicit user approval.
        if (
            object_type == "kernel_extension"
            and team_id
            and team_id not in trusted
            and not attributes.get("is_apple")
        ):
            findings.append(
                _new_finding(
                    "EXT-PY-002",
                    "Third-party kernel extension loaded",
                    (
                        f"Kernel extension {bundle_id} (team {team_id}) is "
                        "loaded. Kernel extensions require explicit user "
                        "approval; this is a finding, not a fact of compromise."
                    ),
                    Severity.INFO,
                    Confidence.MEDIUM,
                    observation,
                )
            )

    return findings
