"""Detection logic for LogHunter.

Detections are implemented in Python (stateful checks across multiple log
observations) because they need time windows, per-user/per-process grouping,
and baseline comparison. Findings are evidence-backed and reference the
triggering log observation(s). External reputation lookups are not performed.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from core.contracts import Confidence, Finding, Severity

MODULE_ID = "log_hunter"


def _load_config() -> dict[str, Any]:
    from pathlib import Path

    import yaml

    path = Path(__file__).resolve().parent / "config.yaml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


# Severity per event type when a single event is surfaced as a finding.
EVENT_SEVERITY: dict[str, Severity] = {
    "auth_failure": Severity.MEDIUM,
    "tcc_change": Severity.MEDIUM,
    "xprotect_event": Severity.MEDIUM,
    "gatekeeper_event": Severity.MEDIUM,
    "system_extension_event": Severity.MEDIUM,
    "crash": Severity.MEDIUM,
    "sudo": Severity.INFO,
    "ssh": Severity.INFO,
    "exec": Severity.INFO,
    "launchd": Severity.INFO,
    "network_event": Severity.INFO,
    "install_activity": Severity.INFO,
    "config_change": Severity.INFO,
    "login": Severity.INFO,
    "logout": Severity.INFO,
}

EVENT_TITLES: dict[str, str] = {
    "auth_failure": "Authentication failure",
    "tcc_change": "TCC permission change",
    "xprotect_event": "XProtect event",
    "gatekeeper_event": "Gatekeeper event",
    "system_extension_event": "System extension event",
    "crash": "Process crash or abnormal termination",
    "sudo": "Sudo execution",
    "ssh": "SSH activity",
    "exec": "Application execution",
    "launchd": "Launchd activity",
    "network_event": "Network-related log event",
    "install_activity": "Software installation activity",
    "config_change": "System configuration change",
    "login": "Login event",
    "logout": "Logout event",
}


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _new_finding(
    rule_id: str,
    title: str,
    description: str,
    severity: Severity,
    confidence: Confidence,
    observations: list[dict[str, Any]],
) -> Finding:
    related = [
        o.get("observation_id", "") for o in observations if o.get("observation_id")
    ]
    evidence = [
        o.get("evidence_reference") for o in observations if o.get("evidence_reference")
    ]
    observations[-1] if observations else {}
    return Finding(
        finding_id=uuid4().hex,
        rule_id=rule_id,
        module_id=MODULE_ID,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        status="new",
        first_seen=_utc_now(),
        last_seen=_utc_now(),
        related_observations=related,
        evidence_references=[ref for ref in evidence if ref],
        explanation=description,
        recommended_actions=[
            "Correlate with the full event timeline",
            "Inspect the owning process and user context",
            "Verify the activity is authorized for this host",
        ],
        references=["https://developer.apple.com/documentation/oslog"],
    )


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def _event_type(observation: dict[str, Any]) -> str | None:
    attributes = observation.get("attributes") or {}
    return attributes.get("event_type")


def _observation_timestamp(observation: dict[str, Any]) -> str | None:
    return observation.get("timestamp")


def run_detections(
    observations: list[dict[str, Any]], config: dict[str, Any] | None = None
) -> list[Finding]:
    """Evaluate normalized log observations and return findings."""
    if config is None:
        config = {}
    detection_cfg = (
        config.get("detection", {}) if isinstance(config.get("detection"), dict) else {}
    )
    enabled = bool(detection_cfg.get("enabled", True))
    if not enabled:
        return []

    findings: list[Finding] = []

    # --- Per-event-type findings -------------------------------------------
    enabled_types = set(
        detection_cfg.get("enabled_event_types", list(EVENT_SEVERITY.keys()))
    )
    for observation in observations:
        event_type = _event_type(observation)
        if event_type not in enabled_types:
            continue
        attributes = observation.get("attributes") or {}
        process_identity = attributes.get("process_identity") or {}
        pid = process_identity.get("pid")
        name = process_identity.get("name") or attributes.get("process") or "unknown"
        user = (
            attributes.get("user")
            or (attributes.get("user_identity") or {}).get("username")
            or "unknown"
        )
        title = EVENT_TITLES.get(event_type, f"Log event: {event_type}")
        description = (
            f"{title} observed for process '{name}' (PID {pid})"
            + (f" as user '{user}'" if user and user != "unknown" else "")
            + f". Event type: {event_type}."
        )
        findings.append(
            _new_finding(
                f"MAC-LOG-{event_type.upper()}",
                title,
                description,
                EVENT_SEVERITY.get(event_type, Severity.INFO),
                Confidence.MEDIUM,
                [observation],
            )
        )

    # --- Repeated authentication failures (cross-observation) --------------
    auth_threshold = int(detection_cfg.get("auth_failure_threshold", 5))
    window_minutes = int(detection_cfg.get("auth_failure_window_minutes", 60))
    window = timedelta(minutes=window_minutes)

    by_user_process: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for observation in observations:
        if _event_type(observation) != "auth_failure":
            continue
        attributes = observation.get("attributes") or {}
        process_identity = attributes.get("process_identity") or {}
        user_identity = attributes.get("user_identity") or {}
        user = user_identity.get("username") or attributes.get("user") or "unknown"
        name = process_identity.get("name") or attributes.get("process") or "unknown"
        key = f"{user}:{name}"
        by_user_process[key].append(observation)

    for key, obs_list in by_user_process.items():
        if len(obs_list) < auth_threshold:
            continue
        # Count failures within any sliding window of the configured size.
        timestamps = sorted(
            ts
            for ts in (_parse_ts(_observation_timestamp(o)) for o in obs_list)
            if ts is not None
        )
        max_in_window = 0
        for i, start_ts in enumerate(timestamps):
            count = 0
            for ts in timestamps[i:]:
                if ts - start_ts <= window:
                    count += 1
                else:
                    break
            max_in_window = max(max_in_window, count)
        if max_in_window < auth_threshold:
            continue
        user, _, name = key.partition(":")
        findings.append(
            _new_finding(
                "MAC-LOG-REPEATED_AUTH_FAILURES",
                "Repeated authentication failures",
                (
                    f"{max_in_window} authentication failures for user '{user}' "
                    f"from process '{name}' within a {window_minutes}-minute "
                    f"window, exceeding the {auth_threshold} threshold."
                ),
                Severity.MEDIUM,
                Confidence.HIGH,
                obs_list,
            )
        )

    # --- Unexpected service activation -------------------------------------
    known_good_labels = set(detection_cfg.get("known_good_launchd_labels", []))
    for observation in observations:
        if _event_type(observation) != "launchd":
            continue
        attributes = observation.get("attributes") or {}
        message = str(attributes.get("message") or "")
        # Heuristic: launchd activation mentions a label/service name.
        label: str | None = None
        for token in message.split():
            if "." in token and token.startswith("com."):
                label = token.rstrip(".,:;")
                break
        if label and not any(label.startswith(prefix) for prefix in known_good_labels):
            findings.append(
                _new_finding(
                    "MAC-LOG-UNEXPECTED_SERVICE_ACTIVATION",
                    "Unexpected service activation",
                    (
                        f"Launchd activity references service '{label}' which is "
                        f"not in the configured known-good baseline. Verify the "
                        f"activation is intentional."
                    ),
                    Severity.INFO,
                    Confidence.MEDIUM,
                    [observation],
                )
            )

    return findings
