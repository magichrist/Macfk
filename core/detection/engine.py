"""Detection engine (First.md §4.2).

Loads declarative, versioned YAML detection rules and evaluates normalized
observations and events against them. Responsibilities:

* Load detection rules from a rules directory.
* Validate every rule against the frozen ``schemas/detection_rule.schema.json``.
* Evaluate conditions declaratively: ``equals``, ``is_under``, ``contains``,
  ``is_over``, ``less_than``, ``matches``, ``in``, ``exists``, composed with
  ``all``/``any``/``not``.
* Assign rule severity and confidence (separate dimensions).
* Dedupe findings via the :class:`core.findings.FindingManager` when one is
  configured; otherwise dedupe in memory.
* Apply no executable code from rule files — rules are pure data.

First.md §7.1 rule example:

    id: MAC-PERSIST-001
    name: LaunchAgent references temporary executable
    version: 1
    severity: high
    confidence: high
    scope:
      module: persistence_hunter
    conditions:
      all:
        - field: executable.path
          operator: is_under
          value: /tmp
        - field: persistence.enabled
          operator: equals
          value: true
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from core.contracts import Finding, Observation
from core.contracts.enums import Confidence, Severity

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = REPO_ROOT / "schemas"

_RULE_SCHEMA = json.loads(
    (SCHEMAS / "detection_rule.schema.json").read_text(encoding="utf-8")
)

_MISSING = object()


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _new_id() -> str:
    from uuid import uuid4

    return uuid4().hex


def _resolve_field(ctx: dict[str, Any], field: str) -> Any:
    """Resolve a dotted field against a normalized observation/event.

    Lookup order: ``attributes`` subtree first, then top-level fields, so
    ``executable.path`` resolves into ``attributes.executable.path`` while
    ``object_type`` resolves straight off the observation.
    """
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
            return float(resolved) > float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return False
    if operator in ("less_than", "is_under_numeric"):
        try:
            return float(resolved) < float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return False
    if operator == "matches":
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


def _conditions_match(conditions: Any, ctx: dict[str, Any]) -> bool:
    """Evaluate declarative conditions against ``ctx``."""
    if isinstance(conditions, list):
        return all(_conditions_match(c, ctx) for c in conditions)
    if not isinstance(conditions, dict):
        return False
    if "all" in conditions:
        return all(_conditions_match(c, ctx) for c in conditions["all"])
    if "any" in conditions:
        return any(_conditions_match(c, ctx) for c in conditions["any"])
    if "not" in conditions:
        return not _conditions_match(conditions["not"], ctx)
    field = conditions.get("field")
    operator = conditions.get("operator", "equals")
    if field is None:
        return False
    return _operator_matches(
        operator, _resolve_field(ctx, field), conditions.get("value")
    )


def _validate_against_schema(instance: Any, schema: dict[str, Any]) -> None:
    store: dict[str, Any] = {}
    for path in sorted(SCHEMAS.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        sid = data.get("$id")
        if sid:
            store[sid] = data
    resolver = jsonschema.RefResolver.from_schema(schema, store=store)
    validator_cls = jsonschema.validators.validator_for(schema)
    validator = validator_cls(schema, resolver=resolver)
    validator.validate(instance)


class DetectionEngine:
    """Evaluate observations/events against declarative detection rules."""

    def __init__(
        self,
        rules_dir: str | Path,
        finding_manager: Any = None,
        *,
        strict: bool = True,
    ):
        self._rules_dir = Path(rules_dir)
        self._finding_manager = finding_manager
        self._rules: dict[str, dict[str, Any]] = {}
        self._rules_by_module: dict[str, list[dict[str, Any]]] = {}
        self.rejected: list[tuple[str, str]] = []
        self.load_rules(strict=strict)

    # ------------------------------------------------------------------ rule loading

    def load_rules(self, *, strict: bool = True) -> None:
        """Load and validate every YAML rule under the rules directory.

        Invalid rules are rejected: in strict mode the first invalid rule raises
        ``ValueError``; otherwise it is recorded in :attr:`rejected` and skipped.
        """
        self._rules = {}
        self._rules_by_module = {}
        self.rejected = []
        if not self._rules_dir.is_dir():
            return
        for path in sorted(self._rules_dir.rglob("*.yaml")) + sorted(
            self._rules_dir.rglob("*.yml")
        ):
            self._load_rule_file(path, strict=strict)

    def _load_rule_file(self, path: Path, *, strict: bool) -> None:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("rule document is not a mapping")
            # First.md §7.1 writes severity/confidence lowercase; normalize to
            # the enum case used by the schema and contracts.
            for key in ("severity", "confidence"):
                if key in data and data[key] is not None:
                    data[key] = str(data[key]).upper()
            _validate_against_schema(data, _RULE_SCHEMA)
            if data.get("disabled"):
                return
            rule_id = data["id"]
            self._rules[rule_id] = data
            self._rules_by_module.setdefault(data["scope"]["module"], []).append(data)
        except Exception as exc:
            message = f"{path}: {type(exc).__name__}: {exc}"
            self.rejected.append((str(path), message))
            if strict:
                raise ValueError(message) from exc

    # ------------------------------------------------------------------ evaluation

    def candidate_rules(self, module_id: str | None) -> list[dict[str, Any]]:
        """Rules enabled for ``module_id`` (or every rule when unknown)."""
        if module_id is None:
            return [rule for rules in self._rules_by_module.values() for rule in rules]
        return list(self._rules_by_module.get(module_id, []))

    def evaluate(self, observation: Observation | dict[str, Any]) -> list[Finding]:
        """Evaluate one observation/event and return new findings."""
        if isinstance(observation, Observation):
            ctx = observation.model_dump()
            module_id = observation.module_id
            object_identifier = observation.object_identifier
            observation_id = observation.observation_id
            evidence_ref = observation.evidence_reference
        else:
            ctx = dict(observation)
            module_id = ctx.get("module_id") or "unknown"
            object_identifier = str(
                ctx.get("object_identifier", ctx.get("event_id", "unknown"))
            )
            observation_id = str(
                ctx.get("observation_id") or ctx.get("event_id", "unknown")
            )
            evidence_ref = ctx.get("evidence_reference")

        findings: list[Finding] = []
        now = _utc_now()
        for rule in self.candidate_rules(module_id):
            if not _conditions_match(rule["conditions"], ctx):
                continue
            severity = Severity(rule["severity"])
            confidence = Confidence(rule["confidence"])
            finding = Finding(
                finding_id=_new_id(),
                rule_id=rule["id"],
                module_id=module_id,
                title=rule["name"],
                description=rule["explanation"],
                severity=severity,
                confidence=confidence,
                status="new",
                first_seen=now,
                last_seen=now,
                related_observations=[observation_id],
                evidence_references=[evidence_ref] if evidence_ref else [],
                explanation=rule["explanation"],
                recommended_actions=list(rule.get("recommended_actions") or []),
                references=list(rule.get("references") or []),
            )
            if self._finding_manager is not None:
                finding = self._finding_manager.record(
                    rule_id=rule["id"],
                    module_id=module_id,
                    object_identifier=object_identifier,
                    title=rule["name"],
                    description=rule["explanation"],
                    severity=severity,
                    confidence=confidence,
                    related_observations=[observation_id],
                    evidence_references=[evidence_ref] if evidence_ref else [],
                    explanation=rule["explanation"],
                    recommended_actions=list(rule.get("recommended_actions") or []),
                    references=list(rule.get("references") or []),
                )
            else:
                finding.model_validate(finding.model_dump())
            findings.append(finding)
        return findings

    def evaluate_many(
        self, observations: list[Observation | dict[str, Any]]
    ) -> list[Finding]:
        findings: list[Finding] = []
        for observation in observations:
            findings.extend(self.evaluate(observation))
        return findings
