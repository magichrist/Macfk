"""Declarative suspicion rules for LogHunter.

Rules are plain YAML in ``rules/logs/`` and validate against the shared
``schemas/detection_rule.schema.json``. Rule *behaviour* is data inside
``scope`` (kind, window, threshold, group-by, off-hours, exclusions) and
``conditions`` — no executable code is ever loaded from a rule file.

Three kinds are supported:

``event``
    One hit per record that satisfies the conditions. This is the "is this
    log line valuable?" rule: matched records are the ones worth exporting.
``threshold``
    N matching records within a time window, grouped by chosen fields
    (e.g. five auth failures for one user in an hour). A timeframed law.
``sequence``
    Ordered stages within a time window (e.g. failures followed by a
    successful login), grouped by user or process.

The evaluator works on raw :class:`~modules.log_hunter.models.LogRecord`
objects *before* normalization, so the module can export only the records a
rule considered relevant instead of every line in the unified log.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from core.contracts import Confidence, Severity

from .models import LogRecord

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RULES_DIR = REPO_ROOT / "rules" / "logs"

_KINDS = {"event", "threshold", "sequence"}


# --------------------------------------------------------------------------- helpers


def parse_timestamp(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp, tolerating a trailing ``Z``."""
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value]
    return [str(value)]


def _field_value(record: LogRecord, name: str) -> Any:
    """Return a rule-addressable field from a log record."""
    field_map: dict[str, Any] = {
        "timestamp": record.timestamp,
        "process": record.process,
        "process_path": record.process_path,
        "pid": record.pid,
        "subsystem": record.subsystem,
        "category": record.category,
        "event_type": record.event_type or "log_entry",
        "message": record.message,
        "message_type": record.message_type,
        "user": record.user,
        "uid": record.uid,
        "source": record.source,
    }
    return field_map.get(name)


def _compare(record: LogRecord, condition: dict[str, Any]) -> bool:
    """Evaluate one declarative condition against one record."""
    name = str(condition.get("field") or "")
    operator = str(condition.get("operator") or "equals").lower()
    expected = condition.get("value")

    actual = _field_value(record, name)
    if operator == "exists":
        present = actual is not None and str(actual) != ""
        return present == bool(expected)
    if actual is None:
        return operator in {"not_equals", "not_in"}
    if isinstance(expected, (list, tuple, set)):
        choices = [str(v).lower() for v in expected]
        actual_lower = str(actual).lower()
        if operator == "in":
            return actual_lower in choices
        if operator == "not_in":
            return actual_lower not in choices
    expected_text = str(expected or "").lower()
    actual_text = str(actual).lower()
    if operator in {"equals", "=="}:
        return actual_text == expected_text
    if operator in {"not_equals", "!="}:
        return actual_text != expected_text
    if operator in {"contains", "contains_any"}:
        needles = _as_list(expected)
        return any(n.lower() in actual_text for n in needles)
    if operator in {"not_contains"}:
        needles = _as_list(expected)
        return not any(n.lower() in actual_text for n in needles)
    if operator in {"matches", "regex"}:
        try:
            return re.search(str(expected or ""), str(actual), re.IGNORECASE) is not None
        except re.error:
            return False
    return False


def _conditions_match(record: LogRecord, conditions: dict[str, Any] | None) -> bool:
    """Evaluate ``all`` / ``any`` / ``not`` groups (all groups ANDed)."""
    if not conditions:
        return True
    if not isinstance(conditions, dict):
        return False
    # A bare condition (used by sequence stages) has no group keys.
    if "field" in conditions:
        return _compare(record, conditions)
    for group, combiner in (("all", all), ("any", any)):
        clauses = conditions.get(group)
        if clauses is None:
            continue
        if not isinstance(clauses, list) or not combiner(
            _compare(record, c) if isinstance(c, dict) else False for c in clauses
        ):
            return False
    negations = conditions.get("not")
    negated = negations is not None and (
        not isinstance(negations, list)
        or any(_compare(record, c) if isinstance(c, dict) else False for c in negations)
    )
    return not negated


def _off_hours(record: LogRecord, start: str, end: str) -> bool:
    """True when a record's UTC time-of-day falls inside [start, end].

    Window may wrap midnight (e.g. 22:00-06:00). Records with an unparseable
    timestamp are kept rather than silently dropped.
    """
    ts = parse_timestamp(record.timestamp)
    if ts is None:
        return True
    try:
        start_h, start_m = (int(p) for p in str(start).split(":")[:2])
        end_h, end_m = (int(p) for p in str(end).split(":")[:2])
    except (TypeError, ValueError):
        return True
    minute = ts.hour * 60 + ts.minute
    begin = start_h * 60 + start_m
    finish = end_h * 60 + end_m
    if begin <= finish:
        return begin <= minute <= finish
    return minute >= begin or minute <= finish


# --------------------------------------------------------------------------- data types


@dataclass(frozen=True)
class LogRule:
    """One loaded suspicion law."""

    id: str
    name: str
    severity: Severity
    confidence: Confidence
    explanation: str
    references: tuple[str, ...]
    recommended_actions: tuple[str, ...]
    false_positive_notes: tuple[str, ...]
    kind: str
    event_types: tuple[str, ...] = ()
    conditions: dict[str, Any] = field(default_factory=dict)
    threshold: int = 1
    window_minutes: int = 0
    group_by: tuple[str, ...] = ()
    stages: tuple[dict[str, Any], ...] = ()
    off_hours: tuple[str, str] | None = None
    exclude_message_contains: tuple[str, ...] = ()
    disabled: bool = False

    @property
    def is_timeframed(self) -> bool:
        return self.kind in {"threshold", "sequence"} and self.window_minutes > 0


@dataclass(frozen=True)
class RuleHit:
    """A rule firing on a set of raw records.

    ``indices`` refer to positions in the record list passed to
    :func:`evaluate_rules`; callers map those to observations they created.
    """

    rule: LogRule
    indices: tuple[int, ...]
    detail: str
    group_key: str | None = None


@dataclass
class RuleSet:
    """Loaded rules plus any problems found while loading them."""

    rules: list[LogRule] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- loading


def load_log_rules(
    config: dict[str, Any] | None = None, rules_dir: str | Path | None = None
) -> RuleSet:
    """Load and validate rule YAML from ``rules/logs``.

    Invalid files are skipped with an error recorded in :class:`RuleSet` so one
    bad rule never disables the whole rule set. The shared JSON schema is
    enforced when ``jsonschema`` is available.
    """
    detection_cfg = (config or {}).get("detection") or {}
    if rules_dir is None:
        rules_dir = detection_cfg.get("rules_dir") or (config or {}).get("rules_dir")
    directory = Path(rules_dir) if rules_dir else DEFAULT_RULES_DIR
    result = RuleSet()

    if not directory.is_dir():
        result.warnings.append(f"no log rules directory at {directory}")
        return result

    schema: dict[str, Any] | None = None
    try:
        import jsonschema

        schema_path = REPO_ROOT / "schemas" / "detection_rule.schema.json"
        if schema_path.is_file():
            schema = __import__("json").loads(schema_path.read_text(encoding="utf-8"))
    except ImportError:  # pragma: no cover - jsonschema is a dev dependency
        pass

    for path in sorted(list(directory.glob("*.yaml")) + list(directory.glob("*.yml"))):
        try:
            import yaml

            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except Exception as exc:  # bad YAML is data, not code
            result.errors.append(f"{path.name}: could not parse rule: {exc}")
            continue
        if not isinstance(data, dict):
            result.errors.append(f"{path.name}: rule must be a mapping")
            continue
        if schema is not None:
            try:
                jsonschema.validate(data, schema)
            except jsonschema.ValidationError as exc:  # type: ignore[possibly-undefined]
                result.errors.append(f"{path.name}: invalid rule: {exc.message}")
                continue
        rule = _build_rule(data)
        if rule is None:
            result.errors.append(f"{path.name}: unsupported rule definition")
            continue
        result.rules.append(rule)

    return result


def _build_rule(data: dict[str, Any]) -> LogRule | None:
    scope = data.get("scope") or {}
    if not isinstance(scope, dict) or scope.get("module") not in {None, "log_hunter"}:
        return None
    kind = str(scope.get("kind") or "event").lower()
    if kind not in _KINDS:
        return None
    try:
        severity = Severity(str(data.get("severity") or "INFO").upper())
        confidence = Confidence(str(data.get("confidence") or "MEDIUM").upper())
    except ValueError:
        return None
    stages_raw = scope.get("stages") or []
    if kind == "sequence" and not isinstance(stages_raw, list):
        return None
    off_hours_raw = scope.get("off_hours")
    off_hours: tuple[str, str] | None = None
    if isinstance(off_hours_raw, (list, tuple)) and len(off_hours_raw) == 2:
        off_hours = (str(off_hours_raw[0]), str(off_hours_raw[1]))
    return LogRule(
        id=str(data.get("id") or ""),
        name=str(data.get("name") or data.get("id") or "Log rule"),
        severity=severity,
        confidence=confidence,
        explanation=str(data.get("explanation") or ""),
        references=tuple(_as_list(data.get("references"))),
        recommended_actions=tuple(_as_list(data.get("recommended_actions"))),
        false_positive_notes=tuple(_as_list(data.get("false_positive_notes"))),
        kind=kind,
        event_types=tuple(_as_list(scope.get("event_types"))),
        conditions=data.get("conditions") if isinstance(data.get("conditions"), dict) else {},
        threshold=max(1, int(scope.get("threshold") or 1)),
        window_minutes=max(0, int(scope.get("window_minutes") or 0)),
        group_by=tuple(_as_list(scope.get("group_by"))),
        stages=tuple(s for s in stages_raw if isinstance(s, dict)),
        off_hours=off_hours,
        exclude_message_contains=tuple(_as_list(scope.get("exclude_message_contains"))),
        disabled=bool(data.get("disabled") or False),
    )


# --------------------------------------------------------------------------- evaluation


def _settings(rule: LogRule, config: dict[str, Any] | None) -> tuple[int, int, tuple[str, ...]]:
    """Resolve threshold/window/exclusions: rule data first, config overrides."""
    detection_cfg = ((config or {}).get("detection") or {})
    threshold = rule.threshold
    window = rule.window_minutes
    exclusions = list(rule.exclude_message_contains)
    if rule.id == "MAC-LOG-REPEATED_AUTH_FAILURES":
        if "auth_failure_threshold" in detection_cfg:
            threshold = max(1, int(detection_cfg["auth_failure_threshold"]))
        if "auth_failure_window_minutes" in detection_cfg:
            window = max(0, int(detection_cfg["auth_failure_window_minutes"]))
    if (
        rule.id == "MAC-LOG-UNEXPECTED_SERVICE_ACTIVATION"
        and "known_good_launchd_labels" in detection_cfg
    ):
        exclusions = [str(v) for v in detection_cfg["known_good_launchd_labels"]]
    return threshold, window, tuple(exclusions)


def _rule_matches(rule: LogRule, record: LogRecord, config: dict[str, Any] | None) -> bool:
    if rule.event_types:
        allowed = {t.lower() for t in rule.event_types}
        enabled = ((config or {}).get("detection") or {}).get("enabled_event_types")
        if enabled is not None:
            allowed &= {str(t).lower() for t in enabled}
        if (record.event_type or "log_entry").lower() not in allowed:
            return False
    if not _conditions_match(record, rule.conditions):
        return False
    _threshold, _window, exclusions = _settings(rule, config)
    if exclusions:
        message = (record.message or "").lower()
        if any(ex.lower() in message for ex in exclusions):
            return False
    if rule.off_hours:
        start, end = rule.off_hours
        detection_cfg = ((config or {}).get("detection") or {})
        start = str(detection_cfg.get("off_hours_start") or start)
        end = str(detection_cfg.get("off_hours_end") or end)
        if not _off_hours(record, start, end):
            return False
    return True


def _group_key(record: LogRecord, fields: tuple[str, ...]) -> str:
    if not fields:
        return ""
    return "|".join(f"{name}={_field_value(record, name)}" for name in fields)


def _evaluate_event(
    rule: LogRule, records: list[LogRecord], config: dict[str, Any] | None
) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for index, record in enumerate(records):
        if _rule_matches(rule, record, config):
            hits.append(
                RuleHit(
                    rule=rule,
                    indices=(index,),
                    detail=_record_detail(record),
                    group_key=_group_key(record, rule.group_by) or None,
                )
            )
    return hits


def _evaluate_threshold(
    rule: LogRule, records: list[LogRecord], config: dict[str, Any] | None
) -> list[RuleHit]:
    threshold, window, _exclusions = _settings(rule, config)
    if window <= 0:
        return []
    groups: dict[str, list[tuple[int, LogRecord]]] = {}
    for index, record in enumerate(records):
        if not _rule_matches(rule, record, config):
            continue
        groups.setdefault(_group_key(record, rule.group_by), []).append((index, record))

    hits: list[RuleHit] = []
    for group_key, entries in sorted(groups.items()):
        entries.sort(key=lambda pair: (parse_timestamp(pair[1].timestamp) or datetime.min.replace(tzinfo=UTC), pair[0]))
        timestamps = [parse_timestamp(r.timestamp) for _, r in entries]
        best: tuple[int, ...] | None = None
        best_count = 0
        for start_index, start_ts in enumerate(timestamps):
            if start_ts is None:
                continue
            members = [start_index]
            for candidate in range(start_index + 1, len(entries)):
                ts = timestamps[candidate]
                if ts is not None and ts - start_ts <= timedelta(minutes=window):
                    members.append(candidate)
                elif ts is None:
                    continue
                else:
                    break
            if len(members) > best_count:
                best_count = len(members)
                best = tuple(entries[i][0] for i in members)
        if best is not None and best_count >= threshold:
            hits.append(
                RuleHit(
                    rule=rule,
                    indices=best,
                    detail=(
                        f"{best_count} matching records within {window} minutes "
                        f"(threshold {threshold})"
                    ),
                    group_key=group_key or None,
                )
            )
    return hits


def _evaluate_sequence(
    rule: LogRule, records: list[LogRecord], config: dict[str, Any] | None
) -> list[RuleHit]:
    if len(rule.stages) < 2:
        return []
    _threshold, window, _exclusions = _settings(rule, config)
    if window <= 0:
        return []
    delta = timedelta(minutes=window)
    groups: dict[str, list[tuple[int, LogRecord]]] = {}
    for index, record in enumerate(records):
        groups.setdefault(_group_key(record, rule.group_by), []).append((index, record))

    hits: list[RuleHit] = []
    for group_key, entries in sorted(groups.items()):
        entries.sort(key=lambda pair: (parse_timestamp(pair[1].timestamp) or datetime.min.replace(tzinfo=UTC), pair[0]))
        for start_index, (first_index, first_record) in enumerate(entries):
            first_ts = parse_timestamp(first_record.timestamp)
            if first_ts is None or not _conditions_match(first_record, rule.stages[0]):
                continue
            matched: list[int] = [first_index]
            prior_ts = first_ts
            for stage in rule.stages[1:]:
                found = False
                for candidate_index, candidate in entries[start_index + 1 :]:
                    ts = parse_timestamp(candidate.timestamp)
                    if ts is None or ts - first_ts > delta or ts < prior_ts:
                        continue
                    if _conditions_match(candidate, stage):
                        matched.append(candidate_index)
                        prior_ts = ts
                        found = True
                        break
                if not found:
                    break
            if len(matched) == len(rule.stages):
                hits.append(
                    RuleHit(
                        rule=rule,
                        indices=tuple(matched),
                        detail=(
                            f"{len(rule.stages)}-stage sequence completed within "
                            f"{window} minutes"
                        ),
                        group_key=group_key or None,
                    )
                )
                break  # one representative sequence per group keeps reports tight
    return hits


def _record_detail(record: LogRecord) -> str:
    parts = [f"event_type={record.event_type or 'log_entry'}"]
    if record.process:
        parts.append(f"process={record.process}")
    if record.user:
        parts.append(f"user={record.user}")
    if record.message:
        text = record.message.strip()
        parts.append(f"message={text[:200]}" + ("…" if len(text) > 200 else ""))
    return ", ".join(parts)


def evaluate_rules(
    records: list[LogRecord],
    ruleset: RuleSet,
    config: dict[str, Any] | None = None,
) -> list[RuleHit]:
    """Evaluate every enabled rule over raw records and return all hits."""
    detection_cfg = ((config or {}).get("detection") or {})
    if not detection_cfg.get("enabled", True):
        return []
    enabled_ids = detection_cfg.get("enabled_rule_ids")
    allowed: set[str] | None = (
        {str(value) for value in enabled_ids} if enabled_ids is not None else None
    )
    disabled_ids = {str(value) for value in detection_cfg.get("disabled_rule_ids") or []}

    hits: list[RuleHit] = []
    for rule in ruleset.rules:
        if rule.disabled or rule.id in disabled_ids:
            continue
        if allowed is not None and rule.id not in allowed:
            continue
        if rule.kind == "event":
            hits.extend(_evaluate_event(rule, records, config))
        elif rule.kind == "threshold":
            hits.extend(_evaluate_threshold(rule, records, config))
        elif rule.kind == "sequence":
            hits.extend(_evaluate_sequence(rule, records, config))
    return hits
