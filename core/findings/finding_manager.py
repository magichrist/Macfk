"""Finding manager (First.md §4.5).

Creates, deduplicates, tracks, and suppresses findings.

* Severity (impact) and confidence (analyst belief) are separate dimensions;
  confidence is not a probability.
* Deduplication is by ``(rule_id, object_identifier)``: re-detecting the same
  object under the same rule refreshes ``last_seen`` and keeps ``first_seen``
  — one finding per rule/object, never duplicate alerts.
* Suppression rules mark matching findings ``suppressed`` without deleting
  them, so they can be reviewed or un-suppressed later.
* Analyst notes and finding-to-finding links are tracked alongside the
  schema-valid :class:`core.contracts.Finding` records.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema

from core.contracts import Finding
from core.contracts.enums import Confidence, Severity

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = REPO_ROOT / "schemas"

_FINDING_SCHEMA = json.loads(
    (SCHEMAS / "finding.schema.json").read_text(encoding="utf-8")
)

_VALID_STATUSES = {"new", "triaged", "suppressed", "resolved", "false_positive"}


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _coerce_enum(value: Any, enum_cls: type, field_name: str) -> Any:
    if isinstance(value, enum_cls):
        return value
    return enum_cls(value)


@dataclass
class SuppressionRule:
    """A suppression rule matched against findings.

    ``object_identifier`` of ``None`` suppresses every object for ``rule_id``.
    ``expires`` is a UTC timestamp; after it, the rule no longer applies.
    """

    rule_id: str
    object_identifier: str | None = None
    reason: str = ""
    expires: str | None = None

    def applies_to(self, rule_id: str, object_identifier: str) -> bool:
        if self.rule_id != rule_id:
            return False
        if (
            self.object_identifier is not None
            and self.object_identifier != object_identifier
        ):
            return False
        return not (self.expires is not None and _utc_now() > self.expires)


class FindingManager:
    """In-memory finding store with deduplication, suppression, and linking."""

    def __init__(self) -> None:
        self._findings: dict[str, Finding] = {}
        self._by_key: dict[
            tuple[str, str], str
        ] = {}  # (rule_id, object_identifier) -> finding_id
        self._suppressions: list[SuppressionRule] = []
        self._notes: dict[str, list[str]] = {}
        self._related: dict[str, set[str]] = {}

    # ------------------------------------------------------------------ suppression

    def add_suppression(
        self,
        rule_id: str,
        *,
        object_identifier: str | None = None,
        reason: str = "",
        expires: str | None = None,
    ) -> None:
        """Register a suppression rule for ``rule_id`` (optionally one object)."""
        self._suppressions.append(
            SuppressionRule(rule_id, object_identifier, reason, expires)
        )

    def remove_suppression(
        self, rule_id: str, object_identifier: str | None = None
    ) -> int:
        """Remove matching suppression rules. Returns the number removed."""
        before = len(self._suppressions)
        self._suppressions = [
            s
            for s in self._suppressions
            if not (s.rule_id == rule_id and s.object_identifier == object_identifier)
        ]
        return before - len(self._suppressions)

    def is_suppressed(self, rule_id: str, object_identifier: str) -> bool:
        return any(s.applies_to(rule_id, object_identifier) for s in self._suppressions)

    # ------------------------------------------------------------------ create / dedupe

    def record(
        self,
        *,
        rule_id: str,
        module_id: str,
        object_identifier: str,
        title: str,
        description: str,
        severity: Severity | str = Severity.MEDIUM,
        confidence: Confidence | str = Confidence.MEDIUM,
        related_observations: list[str] | None = None,
        evidence_references: list[str] | None = None,
        explanation: str = "",
        recommended_actions: list[str] | None = None,
        references: list[str] | None = None,
        status: str = "new",
        first_seen: str | None = None,
        last_seen: str | None = None,
    ) -> Finding:
        """Create a finding, or dedupe an existing (rule_id, object_identifier).

        On dedupe, ``last_seen`` is refreshed and ``first_seen`` is preserved;
        analyst-applied ``status`` is never overwritten by re-detection.
        """
        severity_enum = _coerce_enum(severity, Severity, "severity")
        confidence_enum = _coerce_enum(confidence, Confidence, "confidence")
        if status not in _VALID_STATUSES:
            raise ValueError(f"invalid finding status {status!r}")

        key = (rule_id, object_identifier)
        now = _utc_now()
        suppressed = self.is_suppressed(rule_id, object_identifier)
        final_status = "suppressed" if suppressed else status

        existing_id = self._by_key.get(key)
        if existing_id is not None:
            finding = self._findings[existing_id]
            merged_observations = _unique_sorted(
                list(finding.related_observations) + list(related_observations or [])
            )
            merged_evidence = _unique_sorted(
                list(finding.evidence_references) + list(evidence_references or [])
            )
            # Re-detection refreshes last_seen only; status and first_seen stay.
            updated = Finding(
                finding_id=finding.finding_id,
                rule_id=finding.rule_id,
                module_id=finding.module_id,
                title=title,
                description=description,
                severity=finding.severity,
                confidence=finding.confidence,
                status=finding.status,  # analyst triage state wins
                first_seen=finding.first_seen,
                last_seen=last_seen or now,
                related_observations=merged_observations,
                evidence_references=merged_evidence,
                explanation=finding.explanation or explanation,
                recommended_actions=finding.recommended_actions
                or list(recommended_actions or []),
                references=finding.references or list(references or []),
            )
            self._findings[finding.finding_id] = updated
            self._validate(updated)
            return updated

        finding = Finding(
            finding_id=_new_id(),
            rule_id=rule_id,
            module_id=module_id,
            title=title,
            description=description,
            severity=severity_enum,
            confidence=confidence_enum,
            status=final_status,
            first_seen=first_seen or now,
            last_seen=last_seen or now,
            related_observations=list(related_observations or []),
            evidence_references=list(evidence_references or []),
            explanation=explanation,
            recommended_actions=list(recommended_actions or []),
            references=list(references or []),
        )
        self._validate(finding)
        self._findings[finding.finding_id] = finding
        self._by_key[key] = finding.finding_id
        return finding

    # ------------------------------------------------------------------ read / update

    def get(self, finding_id: str) -> Finding | None:
        return self._findings.get(finding_id)

    def find_by_key(self, rule_id: str, object_identifier: str) -> Finding | None:
        return (
            self._findings.get(self._by_key.get((rule_id, object_identifier), ""))
            if (rule_id, object_identifier) in self._by_key
            else None
        )

    def list(
        self,
        *,
        rule_id: str | None = None,
        module_id: str | None = None,
        status: str | None = None,
        severity: Severity | str | None = None,
        suppressed_only: bool | None = None,
    ) -> list[Finding]:
        results = list(self._findings.values())
        if rule_id is not None:
            results = [f for f in results if f.rule_id == rule_id]
        if module_id is not None:
            results = [f for f in results if f.module_id == module_id]
        if status is not None:
            results = [f for f in results if f.status == status]
        if severity is not None:
            target = severity if isinstance(severity, str) else severity.value
            results = [f for f in results if f.severity.value == target]
        if suppressed_only is not None:
            results = [
                f for f in results if (f.status == "suppressed") == suppressed_only
            ]
        return sorted(results, key=lambda f: f.first_seen)

    def update_status(self, finding_id: str, status: str) -> bool:
        if status not in _VALID_STATUSES:
            raise ValueError(f"invalid finding status {status!r}")
        finding = self._findings.get(finding_id)
        if finding is None:
            return False
        updated = Finding.model_validate(finding.model_dump())
        updated.status = status
        self._validate(updated)
        self._findings[finding_id] = updated
        return True

    def add_note(self, finding_id: str, note: str) -> bool:
        if self._findings.get(finding_id) is None:
            return False
        self._notes.setdefault(finding_id, []).append(note)
        return True

    def notes(self, finding_id: str) -> list[str]:
        return list(self._notes.get(finding_id, []))

    def link(self, finding_id: str, related_finding_id: str) -> bool:
        """Record a two-way relationship between two findings."""
        if finding_id not in self._findings or related_finding_id not in self._findings:
            return False
        if finding_id == related_finding_id:
            return False
        self._related.setdefault(finding_id, set()).add(related_finding_id)
        self._related.setdefault(related_finding_id, set()).add(finding_id)
        return True

    def related_findings(self, finding_id: str) -> list[Finding]:
        ids = self._related.get(finding_id, set())
        return [self._findings[i] for i in sorted(ids) if i in self._findings]

    # ------------------------------------------------------------------ validation

    def _validate(self, finding: Finding) -> None:
        Finding.model_validate(finding.model_dump())
        _validate_against_schema(finding.model_dump(), _FINDING_SCHEMA)


def _new_id() -> str:
    from uuid import uuid4

    return uuid4().hex


def _unique_sorted(values: list[str]) -> list[str]:
    return sorted({v for v in values if v})


# JSON Schema validation with a local ref store (no network access).
def _validate_against_schema(instance: Any, schema: dict[str, Any]) -> None:
    store: dict[str, Any] = {}
    for path in sorted(
        Path(__file__).resolve().parents[2].joinpath("schemas").glob("*.json")
    ):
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
