"""Detection logic for PrivacyHunter.

Atomic checks come from declarative, versioned YAML rules under
``rules/privacy/`` and are evaluated by the shared
:class:`core.detection.engine.DetectionEngine`. Checks that need state across
several observations (suspicious permission combinations, recently modified
permissions) are implemented here in Python.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from core.contracts import Confidence, Finding, Severity
from core.detection.engine import DetectionEngine

RULES_DIR = Path(__file__).resolve().parents[2] / "rules" / "privacy"
CONFIG_PATH = Path(__file__).resolve().parent / "config.yaml"
RECENT_CHANGE_DAYS = 7

_SENSITIVE_PURPOSES = {
    "Full Disk Access",
    "Accessibility",
    "Screen Recording",
    "Microphone",
    "Camera",
    "Location",
}


def _load_config() -> dict[str, Any]:
    try:
        data = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def _recently_modified(timestamp: str | None, days: int) -> bool:
    if not timestamp:
        return False
    try:
        value = float(timestamp)
    except (TypeError, ValueError):
        try:
            value = datetime.fromisoformat(timestamp).timestamp()
        except ValueError:
            return False
    try:
        moment = datetime.fromtimestamp(value, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return False
    cutoff = datetime.now(UTC) - timedelta(days=days)
    return moment >= cutoff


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
        module_id="privacy_hunter",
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
            "Review System Settings > Privacy & Security for this application",
            "Inspect the application signature and origin",
            "Revoke the permission if the application is unrecognized",
        ],
        references=[
            "https://support.apple.com/guide/mac-help/control-access-to-your-mac-mh10705/mac"
        ],
    )


def run_detections(observations: list[dict[str, Any]]) -> list[Finding]:
    """Evaluate observations against YAML rules plus Python cross-checks."""
    findings: list[Finding] = []
    engine = DetectionEngine(RULES_DIR)
    for observation in observations:
        findings.extend(engine.evaluate(observation))

    config = _load_config()
    recent_days = int(config.get("recent_change_days", RECENT_CHANGE_DAYS))
    sensitive_purposes = set(
        config.get("sensitive_purposes", sorted(_SENSITIVE_PURPOSES))
    )

    # Cross-observation: suspicious permission combinations on one application.
    by_bundle: dict[str, list[dict[str, Any]]] = {}
    for observation in observations:
        attributes = observation.get("attributes", {}) or {}
        if not attributes.get("granted"):
            continue
        bundle_id = attributes.get("bundle_id") or observation["object_identifier"]
        by_bundle.setdefault(bundle_id, []).append(attributes)

    for bundle_id, permissions in by_bundle.items():
        purposes = {p.get("purpose") for p in permissions}
        is_apple = any(
            p.get("is_apple") for p in permissions if p.get("bundle_id") == bundle_id
        )
        if (
            "Accessibility" in purposes
            and "Screen Recording" in purposes
            and not is_apple
        ):
            findings.append(
                _new_finding(
                    "MAC-PRIV-PY-001",
                    "Application holds Accessibility and Screen Recording",
                    "One application has both Accessibility and Screen Recording "
                    "permission, a combination frequently abused by spyware.",
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    observations[0] if observations else {},
                )
            )

    # Recently modified sensitive permissions.
    for observation in observations:
        attributes = observation.get("attributes", {}) or {}
        if not attributes.get("granted"):
            continue
        purpose = attributes.get("purpose")
        if purpose not in sensitive_purposes:
            continue
        if _recently_modified(attributes.get("last_modified"), recent_days):
            findings.append(
                _new_finding(
                    "MAC-PRIV-PY-002",
                    f"Sensitive permission recently changed: {purpose}",
                    f"The {purpose} permission was granted or modified within the "
                    f"last {recent_days} days.",
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    observation,
                )
            )

    return findings
