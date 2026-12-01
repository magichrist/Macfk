"""LogHunter module entry point implementing the SecurityModule protocol.

LogHunter takes a read-only snapshot of the Unified Log, evaluates declarative
suspicion rules from ``rules/logs/``, and exports only the records a rule
considered relevant. Findings are correlations over those same records —
single suspicious events, threshold bursts and ordered sequences within a
time window. It is *not* continuous telemetry.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from core.contracts import (
    CollectionGap,
    ModuleResult,
    ModuleStatus,
)

from .collector import KNOWN_EVENT_TYPES, collect_logs
from .detections import _load_config, findings_from_hits
from .normalizer import normalize_record, observation_to_model
from .rules import evaluate_rules, load_log_rules

EXPORT_MODES = ("rule_matches", "security_events", "all")


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def create_module():
    return LogHunter()


class LogHunter:
    def describe(self) -> dict[str, Any]:
        return {
            "id": "log_hunter",
            "name": "LogHunter",
            "version": "1.1.0",
            "description": (
                "Collects a bounded Unified Log snapshot, applies declarative "
                "suspicion rules (event, threshold and timeframed sequence), "
                "and exports only security-relevant records: authentication, "
                "sudo, SSH, TCC, XProtect/Gatekeeper, system extensions, "
                "crashes, suspicious commands and unexpected service activity."
            ),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any]
    ) -> ModuleResult:
        started_at = _utc_now()
        module_id = str(context.get("module_id", "log_hunter"))
        module_version = str(context.get("module_version", "1.1.0"))

        config = _load_config()
        if isinstance(options, dict):
            # Shallow merge: runtime options override config values.
            for key, value in options.items():
                if key == "detection" and isinstance(value, dict):
                    config.setdefault("detection", {}).update(value)
                else:
                    config[key] = value

        # Collection options: config.yaml supplies defaults, runtime options
        # override them. Previously only `options` was read, so a plain
        # `macfk run log_hunter` ignored every configured collection bound and
        # ran an unbounded `log show` that stalled until timeout.
        runtime = options if isinstance(options, dict) else {}
        collection = dict(config.get("collection") or {})
        collection.update({k: v for k, v in runtime.items() if k in collection or k in {
            "last", "timeout", "fixture_dir", "start_time", "end_time", "process",
            "subsystem", "event_types", "custom_predicate", "limit", "executor",
            "debug",
        }})

        fixture_dir = collection.get("fixture_dir")
        start_time = collection.get("start_time")
        end_time = collection.get("end_time")
        last = collection.get("last")
        process = collection.get("process") or collection.get("process_filter")
        subsystem = collection.get("subsystem") or collection.get("subsystem_filter")
        event_types = collection.get("event_types")
        custom_predicate = collection.get("custom_predicate")
        limit = collection.get("limit")
        timeout = collection.get("timeout", 240.0)
        debug = bool(collection.get("debug", True))

        # `limit: 0` in config means "no cap"; pass None to keep it a no-op.
        if limit is not None and int(limit) <= 0:
            limit = None

        executor = runtime.get("executor")
        from core.execution.subprocess_runner import run_command

        if executor is None:
            executor = run_command

        outcome = await collect_logs(
            executor=executor,
            fixture_dir=fixture_dir,
            start_time=start_time,
            end_time=end_time,
            last=last,
            process=process,
            subsystem=subsystem,
            event_types=event_types,
            custom_predicate=custom_predicate,
            limit=limit,
            timeout=float(timeout),
            debug=debug,
        )

        warnings = list(outcome.warnings)
        errors = list(outcome.errors)
        ruleset = load_log_rules(config=config)
        warnings.extend(ruleset.warnings)
        errors.extend(ruleset.errors)
        hits = evaluate_rules(outcome.records, ruleset, config=config)

        # ---- export selection: only records the rules found valuable --------
        export_cfg = dict(config.get("export") or {})
        mode = str(export_cfg.get("mode") or "rule_matches").lower()
        if mode not in EXPORT_MODES:
            warnings.append(f"unknown export mode {mode!r}; using rule_matches")
            mode = "rule_matches"
        detection_cfg = config.get("detection") or {}
        if mode == "rule_matches" and (
            not detection_cfg.get("enabled", True) or not ruleset.rules
        ):
            # Detection off (or no rules) must never silently export nothing.
            mode = "security_events"
            warnings.append(
                "rule evaluation unavailable; exported all security-relevant "
                "event types instead"
            )
        try:
            max_records = int(export_cfg.get("max_records") or 0)
        except (TypeError, ValueError):
            max_records = 0
            warnings.append("invalid export.max_records; no export cap applied")

        hit_indices: set[int] = set()
        for hit in hits:
            hit_indices.update(hit.indices)
        security_types = {
            name for name in KNOWN_EVENT_TYPES if name != "log_entry"
        }
        configured_types = export_cfg.get("security_event_types")
        if isinstance(configured_types, list) and configured_types:
            security_types = {str(name) for name in configured_types}

        if mode == "rule_matches":
            candidates = sorted(hit_indices)
        elif mode == "security_events":
            candidates = [
                index
                for index, record in enumerate(outcome.records)
                if index in hit_indices
                or (record.event_type or "log_entry") in security_types
            ]
        else:  # all — the legacy, verbose export; explicitly opt-in
            candidates = list(range(len(outcome.records)))

        export_truncated = False
        if max_records > 0 and len(candidates) > max_records:
            # Rule-matched evidence is exported before ordinary security events.
            candidates.sort(
                key=lambda index: (
                    index not in hit_indices,
                    outcome.records[index].timestamp,
                )
            )
            dropped = len(candidates) - max_records
            candidates = candidates[:max_records]
            export_truncated = True
            warnings.append(
                f"export cap reached at {max_records} records; "
                f"{dropped} relevant records were not exported"
            )

        selected = [outcome.records[index] for index in candidates]
        observations_by_index: dict[int, dict[str, Any]] = {
            index: normalize_record(outcome.records[index], module_id=module_id)
            for index in candidates
        }
        observations = [observations_by_index[index] for index in candidates]
        findings = findings_from_hits(
            hits, outcome.records, observations_by_index, module_id=module_id
        )

        # Keep the real failure detail in the gap so the report explains what
        # could not be collected. `required_permission` is optional and is
        # omitted (None) unless the cause was actually a permission problem.
        gap_reason = "; ".join(outcome.errors) or "collection source unavailable"
        collection_gaps = [
            CollectionGap(
                resource=gap,
                reason=gap_reason,
                required_permission=None,
            )
            for gap in outcome.gaps
        ]
        status = (
            ModuleStatus.PARTIAL
            if (collection_gaps or errors)
            else ModuleStatus.SUCCESS
        )
        matched_rules = sorted({hit.rule.id for hit in hits})
        hit_counts: dict[str, int] = {}
        for hit in hits:
            hit_counts[hit.rule.id] = hit_counts.get(hit.rule.id, 0) + 1

        return ModuleResult(
            module_id=module_id,
            module_version=module_version,
            started_at=started_at,
            completed_at=_utc_now(),
            status=status,
            observations=[observation_to_model(o) for o in observations],
            findings=findings,
            evidence=[],
            warnings=warnings,
            errors=errors,
            collection_gaps=collection_gaps,
            statistics={
                # Collection scope is reported explicitly: a 5-minute window
                # is a snapshot, never "every log on the host".
                "log_records": len(selected),
                "raw_records": outcome.raw_record_count,
                "collected_records": len(outcome.records),
                "filtered_out": outcome.filtered_out,
                "discarded_noise": len(outcome.records) - len(selected),
                "export_mode": mode,
                "export_cap": max_records,
                "export_truncated": export_truncated,
                "observations": len(observations),
                "findings": len(findings),
                "collection_gaps": len(collection_gaps),
                "tools_used": outcome.tools_used,
                "collection_window": outcome.window or "unbounded",
                "collection_level": outcome.level,
                "output_truncated": outcome.output_truncated,
                "collection_duration_seconds": round(outcome.duration_seconds, 2),
                "rules_evaluated": len(ruleset.rules),
                "rules_matched": len(matched_rules),
                "matched_rule_ids": matched_rules,
                "rule_hit_counts": hit_counts,
            },
        )
