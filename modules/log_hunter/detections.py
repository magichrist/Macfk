"""Detection logic for LogHunter.

Findings come from declarative rules in ``rules/logs/`` (see
:mod:`modules.log_hunter.rules`). The rules handle both single suspicious
records and stateful, timeframed patterns — repeated failures in a sliding
window and ordered sequences — so the old hand-written detection loops are
gone. Every finding cites the raw records that triggered its rule; those same
records are the only ones exported as observations.

``run_detections(observations, config)`` is kept as a compatibility entry
point for callers that already hold normalized observations. It converts them
back to lightweight log records, evaluates the same rules, and preserves the
observation IDs in the resulting findings.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml

from core.contracts import Finding, Severity

from .models import LogRecord
from .rules import RuleHit, evaluate_rules, load_log_rules, parse_timestamp

MODULE_ID = "log_hunter"

# Kept for callers that import these tables; rule files are now the source of
# truth for severities and titles.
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


def _load_config() -> dict[str, Any]:
    path = Path(__file__).resolve().parent / "config.yaml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _first_sentence(text: str) -> str:
    text = " ".join(str(text or "").split())
    if not text:
        return ""
    first = text.split(". ", 1)[0]
    return first if first.endswith(".") else first + "."


def _timestamps(
    records: list[LogRecord],
) -> tuple[str, str]:
    parsed = [ts for ts in (parse_timestamp(r.timestamp) for r in records) if ts]
    if not parsed:
        now = _utc_now()
        return now, now
    return min(parsed).isoformat(), max(parsed).isoformat()


def finding_from_hit(
    hit: RuleHit,
    records: list[LogRecord],
    observations_by_index: dict[int, dict[str, Any]],
    module_id: str = MODULE_ID,
) -> Finding | None:
    """Build one evidence-backed finding from a rule hit.

    Only records that were actually exported (i.e. have an observation) are
    cited. A hit whose evidence was fully capped out produces no finding,
    so no finding ever references a missing observation.
    """
    hit_records = [records[i] for i in hit.indices if i < len(records)]
    related = [
        str(observations_by_index[i]["observation_id"])
        for i in hit.indices
        if i in observations_by_index and observations_by_index[i].get("observation_id")
    ]
    if not related:
        return None
    evidence = [
        str(observations_by_index[i]["evidence_reference"])
        for i in hit.indices
        if i in observations_by_index and observations_by_index[i].get("evidence_reference")
    ]
    rule = hit.rule
    detail = hit.detail
    if hit.group_key:
        detail += f"; group {hit.group_key}"
    description = f"{rule.name}: {detail}. {_first_sentence(rule.explanation)}".strip()
    first_seen, last_seen = _timestamps(hit_records)
    return Finding(
        finding_id=uuid4().hex,
        rule_id=rule.id,
        module_id=module_id,
        title=rule.name,
        description=description,
        severity=rule.severity,
        confidence=rule.confidence,
        status="new",
        first_seen=first_seen,
        last_seen=last_seen,
        related_observations=related,
        evidence_references=list(dict.fromkeys(evidence)),
        explanation=rule.explanation,
        recommended_actions=list(rule.recommended_actions),
        references=list(rule.references) or ["https://developer.apple.com/documentation/oslog"],
    )


def findings_from_hits(
    hits: list[RuleHit],
    records: list[LogRecord],
    observations_by_index: dict[int, dict[str, Any]],
    module_id: str = MODULE_ID,
) -> list[Finding]:
    """Convert rule hits to findings, skipping hits without exported evidence."""
    findings: list[Finding] = []
    for hit in hits:
        finding = finding_from_hit(hit, records, observations_by_index, module_id=module_id)
        if finding is not None:
            findings.append(finding)
    return findings


def _record_from_observation(observation: dict[str, Any]) -> LogRecord:
    """Recover a raw record from a normalized observation dict (compat path)."""
    attributes = observation.get("attributes") or {}
    identity = attributes.get("process_identity") or {}
    user_identity = attributes.get("user_identity") or {}
    object_identity = attributes.get("object_identity") or {}
    return LogRecord(
        timestamp=str(observation.get("timestamp") or attributes.get("timestamp") or ""),
        process=str(identity.get("name") or attributes.get("process") or "") or None,
        pid=int(identity["pid"]) if identity.get("pid") is not None else None,
        process_start_time=identity.get("start_time"),
        subsystem=str(object_identity.get("subsystem") or attributes.get("subsystem") or "") or None,
        category=str(object_identity.get("category") or attributes.get("category") or "") or None,
        event_type=str(attributes.get("event_type") or "log_entry"),
        message=str(attributes.get("message") or ""),
        user=str(user_identity.get("username") or attributes.get("user") or "") or None,
        uid=int(user_identity["uid"]) if user_identity.get("uid") is not None else None,
        source=str(observation.get("source") or attributes.get("event_source") or "unified_log"),
    )


def run_detections(
    observations: list[dict[str, Any]], config: dict[str, Any] | None = None
) -> list[Finding]:
    """Evaluate declarative log rules over normalized observations.

    Compatibility entry point: the rule engine itself consumes raw records, so
    observation dicts are mapped back to record-shaped objects and the
    observation IDs are carried into the findings.
    """
    if not observations:
        return []
    ruleset = load_log_rules(config=config)
    records = [_record_from_observation(o) for o in observations]
    hits = evaluate_rules(records, ruleset, config=config)
    mapping = {
        index: observation
        for index, observation in enumerate(observations)
        if isinstance(observation, dict)
    }
    return findings_from_hits(hits, records, mapping)
