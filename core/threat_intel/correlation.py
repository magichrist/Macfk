"""Correlation rule evaluator (First.md §7.4).

Evaluates the cross-module correlation chains under ``rules/correlations/``
against a set of normalized observations. A chain fires only when every
contributing observation exists. Results are investigation patterns, never
automatic proof of compromise.

This is the reference evaluator for ``rules/correlations/`` (owned by agent-07).
The rules themselves are declarative YAML and contain no executable code.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml

from core.contracts import Finding, Observation
from core.contracts.enums import Confidence, Severity

REPO_ROOT = Path(__file__).resolve().parents[2]


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


_MISSING = object()


def _resolve_field(ctx: dict[str, Any], field: str) -> Any:
    parts = field.split(".")
    candidates = []
    attributes = ctx.get("attributes")
    if isinstance(attributes, dict):
        candidates.append(attributes)
    candidates.append(ctx)
    for candidate in candidates:
        value: Any = candidate
        for part in parts:
            if not isinstance(value, dict) or part not in value:
                value = _MISSING
                break
            value = value[part]
        if value is not _MISSING:
            return value
    return _MISSING


def _operator_matches(operator: str, resolved: Any, value: Any) -> bool:
    if operator == "equals":
        return resolved == value
    if operator == "not_equals":
        return resolved != value
    if operator == "contains":
        if isinstance(resolved, str):
            return str(value) in resolved
        if isinstance(resolved, list):
            return value in resolved
        return str(value) in str(resolved)
    if operator == "is_under":
        if not isinstance(resolved, str):
            return False
        base = str(value).rstrip("/")
        return resolved == base or resolved.startswith(base + "/")
    if operator in ("is_over", "greater_than"):
        try:
            return float(resolved) > float(value)
        except (TypeError, ValueError):
            return False
    if operator in ("less_than", "is_under_numeric"):
        try:
            return float(resolved) < float(value)
        except (TypeError, ValueError):
            return False
    if operator == "matches":
        import re

        try:
            return re.search(str(value), str(resolved)) is not None
        except re.error:
            return False
    if operator == "in":
        if not isinstance(value, list):
            return False
        return resolved in value
    if operator == "exists":
        return (resolved is not _MISSING) == bool(value)
    return False


def _observation_ctx(obs: Observation) -> dict[str, Any]:
    return {
        "observation_id": obs.observation_id,
        "module_id": obs.module_id,
        "source": obs.source,
        "timestamp": obs.timestamp,
        "object_type": obs.object_type,
        "object_identifier": obs.object_identifier,
        "attributes": dict(obs.attributes or {}),
        "evidence_reference": obs.evidence_reference,
    }


def _eval_condition(
    cond: Any, observations: list[Observation]
) -> tuple[bool, list[Observation]]:
    """Evaluate one condition against an observation *set*.

    Returns ``(matched, witnesses)`` where witnesses are observations that
    satisfied the condition. For ``all``, every sub-condition must be matched by
    at least one observation (possibly a different observation per condition),
    which models the ``A + B + C + D`` correlation chains in First.md §7.4.
    """
    if isinstance(cond, list):
        witnesses: list[Observation] = []
        for sub in cond:
            ok, sub_wits = _eval_condition(sub, observations)
            if not ok:
                return False, []
            witnesses.extend(sub_wits)
        return True, witnesses
    if not isinstance(cond, dict):
        return False, []
    if "all" in cond:
        witnesses = []
        for sub in cond["all"]:
            ok, sub_wits = _eval_condition(sub, observations)
            if not ok:
                return False, []
            witnesses.extend(sub_wits)
        return True, witnesses
    if "any" in cond:
        for sub in cond["any"]:
            ok, sub_wits = _eval_condition(sub, observations)
            if ok:
                return True, sub_wits
        return False, []
    if "not" in cond:
        ok, _ = _eval_condition(cond["not"], observations)
        return (not ok), []
    field = cond.get("field")
    if field is None:
        return False, []
    operator = cond.get("operator", "equals")
    value = cond.get("value")
    for obs in observations:
        if _operator_matches(
            operator, _resolve_field(_observation_ctx(obs), field), value
        ):
            return True, [obs]
    return False, []


class CorrelationEngine:
    """Evaluate correlation rules from ``rules/correlations/`` against observations."""

    def __init__(self, rules_dir: str | Path | None = None) -> None:
        if rules_dir is None:
            rules_dir = REPO_ROOT / "rules" / "correlations"
        self._rules_dir = Path(rules_dir)
        self._rules: list[dict[str, Any]] = []
        self.load_rules()

    def load_rules(self) -> None:
        self._rules = []
        if not self._rules_dir.is_dir():
            return
        for path in sorted(self._rules_dir.glob("*.yaml")) + sorted(
            self._rules_dir.glob("*.yml")
        ):
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            for key in ("severity", "confidence"):
                if key in data and data[key] is not None:
                    data[key] = str(data[key]).upper()
            self._validate(data)
            self._rules.append(data)

    def _validate(self, data: dict[str, Any]) -> None:
        for key in (
            "id",
            "name",
            "version",
            "severity",
            "confidence",
            "scope",
            "conditions",
            "explanation",
        ):
            if key not in data:
                raise ValueError(f"correlation rule missing {key}")
        Severity(data["severity"])
        Confidence(data["confidence"])

    def candidate_rules(self) -> list[dict[str, Any]]:
        return list(self._rules)

    def evaluate(self, observations: list[Observation]) -> list[Finding]:
        """Return a finding for every chain whose contributing observations all exist."""
        findings: list[Finding] = []
        now = _utc_now()
        for rule in self._rules:
            matched, witnesses = _eval_condition(rule["conditions"], observations)
            if not matched:
                continue
            severity = Severity(rule["severity"])
            confidence = Confidence(rule["confidence"])
            finding = Finding(
                finding_id=uuid4().hex,
                rule_id=rule["id"],
                module_id="correlation",
                title=rule["name"],
                description=rule["explanation"],
                severity=severity,
                confidence=confidence,
                status="new",
                first_seen=now,
                last_seen=now,
                related_observations=[w.observation_id for w in witnesses],
                explanation=(
                    rule["explanation"]
                    + " This is a correlation pattern (First.md §7.4): an "
                    "investigation lead, not automatic proof of compromise."
                ),
                recommended_actions=list(rule.get("recommended_actions") or []),
                references=list(rule.get("references") or []),
            )
            findings.append(finding)
        return findings
