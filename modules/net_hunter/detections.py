"""Detection logic for NetHunter.

Atomic checks come from declarative, versioned YAML rules under
``rules/network/`` and are evaluated by the shared
:class:`core.detection.engine.DetectionEngine`. Checks that need state across
several observations (connection frequency per process, newly communicating
executables relative to a configured baseline) are implemented here in Python.

All findings are evidence-backed: each references the socket observation that
triggered it. External reputation lookups are opt-in and never performed here.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts import Confidence, Finding, Severity
from core.detection.engine import DetectionEngine

RULES_DIR = Path(__file__).resolve().parents[2] / "rules" / "network"
CONFIG_PATH = Path(__file__).resolve().parent / "config.yaml"

# Default allowlist for benign, commonly seen local/loopback destinations that
# should not generate findings on their own. Operators extend via config.yaml.
DEFAULT_ALLOWLIST_IPS = {
    "127.0.0.1",
    "::1",
    "0.0.0.0",
    "::",
    "224.0.0.0",
    "239.255.255.250",
    "fe80::",
    "ff02::",
    "ff05::",
}
DEFAULT_ALLOWLIST_PORTS = {53, 67, 68, 123, 161, 162, 5353, 631}

# Threshold above which a single process's established connections are treated
# as high frequency (snapshot-based signal only, not proof of exfiltration).
DEFAULT_CONNECTION_FREQUENCY_THRESHOLD = 20


def _load_config() -> dict[str, Any]:
    import yaml

    try:
        data = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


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
        module_id="net_hunter",
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        status="new",
        first_seen=_utc_now(),
        last_seen=_utc_now(),
        related_observations=[observation.get("observation_id", "")],
        evidence_references=(
            [observation.get("evidence_reference")]
            if observation.get("evidence_reference")
            else []
        ),
        explanation=description,
        recommended_actions=[
            "Inspect the owning process signature and executable path",
            "Correlate with process and DNS evidence",
            "Verify the destination is authorized for this host",
        ],
        references=["https://developer.apple.com/documentation/network"],
    )


def _is_allowlisted(attributes: dict[str, Any], config: dict[str, Any]) -> bool:
    """Return True when a socket observation targets a benign allowlisted destination."""
    allowlist_ips = set(config.get("allowlist_ips", [])) | DEFAULT_ALLOWLIST_IPS
    allowlist_ports = set(config.get("allowlist_ports", [])) | DEFAULT_ALLOWLIST_PORTS
    remote_address = attributes.get("remote_address")
    remote_port = attributes.get("remote_port")
    if remote_address in allowlist_ips:
        return True
    # Any localhost address is allowlisted.
    if remote_address and remote_address.startswith(("127.", "::1", "fe80::")):
        return True
    return remote_port in allowlist_ports


def run_detections(
    observations: list[dict[str, Any]], config: dict[str, Any] | None = None
) -> list[Finding]:
    """Evaluate observations against YAML rules plus Python cross-checks."""
    if config is None:
        config = _load_config()

    findings: list[Finding] = []

    # --- Declarative rules via the shared detection engine -------------------
    engine = DetectionEngine(RULES_DIR)
    for observation in observations:
        if observation.get("object_type") != "socket":
            continue
        findings.extend(engine.evaluate(observation))

    # --- Python cross-checks (state across observations) ---------------------

    # Allowlist suppression: drop rule findings on benign destinations.
    set(config.get("allowlist_domains", []))
    allowlist_ips = set(config.get("allowlist_ips", [])) | DEFAULT_ALLOWLIST_IPS
    allowlist_ports = set(config.get("allowlist_ports", [])) | DEFAULT_ALLOWLIST_PORTS

    suppressed: list[Finding] = []
    kept: list[Finding] = []
    for finding in findings:
        # Locate the triggering observation to inspect its destination.
        trigger: dict[str, Any] | None = None
        for observation in observations:
            if observation.get("observation_id") in finding.related_observations:
                trigger = observation
                break
        attributes = (trigger.get("attributes") if trigger else {}) or {}
        remote_address = attributes.get("remote_address")
        remote_port = attributes.get("remote_port")
        if (
            remote_address in allowlist_ips
            or (remote_address and remote_address.startswith(("127.", "::1", "fe80::")))
            or remote_port in allowlist_ports
        ):
            suppressed.append(finding)
            continue
        kept.append(finding)
    findings = kept

    # --- Connection frequency per process ------------------------------------
    frequency_threshold = int(
        config.get(
            "connection_frequency_threshold", DEFAULT_CONNECTION_FREQUENCY_THRESHOLD
        )
    )
    per_process: dict[str, list[dict[str, Any]]] = {}
    for observation in observations:
        attributes = observation.get("attributes", {}) or {}
        if not attributes.get("is_established"):
            continue
        process_name = attributes.get("process_name") or "unknown"
        pid = attributes.get("pid")
        key = f"{process_name}:{pid}" if pid is not None else process_name
        per_process.setdefault(key, []).append(observation)

    for key, obs_list in per_process.items():
        if len(obs_list) < frequency_threshold:
            continue
        # Pick the most recent observation as the finding's anchor.
        anchor = obs_list[-1]
        process_name, _, pid_s = key.rpartition(":")
        findings.append(
            _new_finding(
                "MAC-NET-PY-001",
                "High connection frequency from a single process",
                (
                    f"Process '{process_name}' (PID {pid_s or 'unknown'}) has "
                    f"{len(obs_list)} established socket observations in this "
                    f"snapshot, above the {frequency_threshold} threshold. A "
                    f"snapshot signal only — not continuous surveillance."
                ),
                Severity.MEDIUM,
                Confidence.MEDIUM,
                anchor,
            )
        )

    # --- Newly communicating executables vs configured baseline --------------
    baseline_executables = set(config.get("known_good_executables", []))
    if baseline_executables:
        for observation in observations:
            attributes = observation.get("attributes", {}) or {}
            if not attributes.get("is_established"):
                continue
            process_path = attributes.get("process_path")
            if not process_path or process_path in baseline_executables:
                continue
            findings.append(
                _new_finding(
                    "MAC-NET-PY-002",
                    "Executable communicating outside configured baseline",
                    (
                        f"Executable {process_path} has an established network "
                        f"connection but is not in the configured known-good "
                        f"baseline. Investigate whether this is expected."
                    ),
                    Severity.MEDIUM,
                    Confidence.LOW,
                    observation,
                )
            )

    return findings
