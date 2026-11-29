"""Forensic analysis of exported MacSOC module-result documents.

An exported document is the raw ``ModuleResult`` JSON written by
``macfk run <id> -w <file>``. This module turns one into a self-contained
analysis document built for blue-team triage and forensic review:

* findings are enriched with the observations that support them (the actual
  processes, paths, hashes, signatures, ports and users involved),
* re-usable pivot entities are extracted,
* a chronology is assembled,
* collection coverage is stated explicitly so analysts do not mistake missing
  data for clean systems.

The analyzer is pure: no I/O, no clock reads (the caller supplies
``analysed_at``), no CLI dependency. Output is deterministic for a given input.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

SCHEMA = "macfk.analysis.v2"

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
CONFIDENCE_ORDER = ["HIGH", "MEDIUM", "LOW"]

SEVERITY_POINTS: dict[str, int] = {
    "CRITICAL": 40,
    "HIGH": 25,
    "MEDIUM": 12,
    "LOW": 5,
    "INFO": 0,
}
CONFIDENCE_FACTOR: dict[str, float] = {
    "HIGH": 1.0,
    "MEDIUM": 0.75,
    "LOW": 0.5,
}
RISK_LEVELS: dict[str, int] = {
    "CRITICAL": 80,
    "HIGH": 60,
    "MEDIUM": 35,
    "LOW": 1,
}

MAX_TOTAL_ITEMS = 200
INTERESTING_TYPES = {
    "remote_login",
    "active_session",
    "login_history",
    "socket",
    "process",
    "hardening_check",
    "download",
    "browser_extension",
    "native_messaging_host",
    "kernel_extension",
    "driver_extension",
    "network_extension",
    "system_extension",
    "vpn_config",
    "route",
    "firewall_config",
}


def _enum_value(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("value")
    return str(value or "").upper()


def _risk_level(score: int) -> str:
    for level, floor in RISK_LEVELS.items():
        if score >= floor:
            return level
    return "NONE"


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def _name_of(value: Any) -> Any:
    """Accept either a plain process name or a nested identity dict."""
    if isinstance(value, dict):
        return value.get("name")
    return value


def _dedupe(items: list[Any]) -> list[Any]:
    seen: set[str] = set()
    out: list[Any] = []
    for item in items:
        if isinstance(item, dict) and item.get("name") is not None:
            # One process identity per (name, pid), regardless of which
            # subsystem or event carried it.
            key = repr(("process", item.get("name"), item.get("pid")))
        else:
            key = repr(item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def summarize_observation(obs: dict[str, Any]) -> dict[str, Any]:
    """Produce a compact, typed entity summary for one observation."""
    kind = str(obs.get("object_type") or "observation")
    attrs = obs.get("attributes") or {}
    if not isinstance(attrs, dict):
        attrs = {}
    summary: dict[str, Any] = {
        "kind": kind,
        "observation_id": obs.get("observation_id"),
        "source": obs.get("source"),
        "timestamp": obs.get("timestamp"),
        "evidence_reference": obs.get("evidence_reference"),
        "object_identifier": obs.get("object_identifier"),
    }

    if kind == "process":
        proc = attrs.get("process") or {}
        exe = attrs.get("executable") or {}
        signing = attrs.get("code_signing") or {}
        parent = attrs.get("parent") or {}
        args = proc.get("args") or exe.get("args") or []
        summary.update(
            {
                "pid": proc.get("pid"),
                "ppid": proc.get("ppid"),
                "name": proc.get("name"),
                "path": proc.get("path") or exe.get("path"),
                "user": proc.get("user"),
                "group": proc.get("group"),
                "parent_pid": parent.get("pid"),
                "parent_name": parent.get("name"),
                "parent_path": parent.get("path"),
                "args": args if isinstance(args, list) else [],
                "start_time": proc.get("start_time"),
                "signed": signing.get("signed"),
                "signer": signing.get("signer"),
                "team_id": signing.get("team_id"),
                "sha256": exe.get("sha256"),
                "exists": exe.get("exists"),
            }
        )
    elif kind in {"socket", "network_connection"}:
        summary.update(
            {
                "pid": attrs.get("pid"),
                "process_name": attrs.get("process_name"),
                "process_path": attrs.get("process_path"),
                "protocol": attrs.get("protocol"),
                "local_address": attrs.get("local_address"),
                "local_port": attrs.get("local_port"),
                "remote_address": attrs.get("remote_address"),
                "remote_port": attrs.get("remote_port"),
                "state": attrs.get("state"),
                "uid": attrs.get("uid"),
            }
        )
    elif kind in {
        "kernel_extension",
        "driver_extension",
        "network_extension",
        "system_extension",
        "browser_extension",
        "native_messaging_host",
    }:
        summary.update(
            {
                "bundle_id": attrs.get("bundle_id"),
                "path": attrs.get("executable_path") or attrs.get("path"),
                "team_id": attrs.get("team_id"),
                "signed": attrs.get("signed"),
                "version": attrs.get("version"),
                "state": attrs.get("state"),
                "is_apple": attrs.get("is_apple"),
            }
        )
    elif kind == "hardening_check":
        summary.update(
            {
                "check": attrs.get("check"),
                "status": attrs.get("status"),
                "enabled": attrs.get("enabled"),
                "detail": attrs.get("detail"),
                "source": attrs.get("source") or summary["source"],
            }
        )
    elif kind in {"download", "file", "archive_creation_summary"}:
        summary.update(
            {
                "path": attrs.get("path"),
                "sha256": attrs.get("sha256"),
                "size": attrs.get("size"),
                "quarantine_origin": attrs.get("quarantine_origin"),
            }
        )
    elif kind == "active_session":
        session = attrs.get("session") or {}
        summary.update(
            {
                "user": session.get("username"),
                "tty": session.get("tty"),
                "time": session.get("time"),
            }
        )
    elif kind in {"log_event", "event", "log_entry"}:
        # Unified Log and other event sources carry their facts in flat attrs
        # plus nested identity objects. Surface them instead of leaving every
        # evidence/pivot column empty for this very common observation type.
        proc = attrs.get("process_identity") or {}
        user = attrs.get("user_identity") or {}
        obj = attrs.get("object_identity") or {}
        summary.update(
            {
                "event_type": attrs.get("event_type") or obj.get("event_type"),
                "message": attrs.get("message"),
                "pid": attrs.get("pid") if attrs.get("pid") is not None else proc.get("pid"),
                "process_name": _name_of(attrs.get("process")) or proc.get("name"),
                "process_path": attrs.get("process_path") or proc.get("path"),
                "uid": attrs.get("uid") if attrs.get("uid") is not None else user.get("uid"),
                "user": attrs.get("user") or user.get("username"),
                "subsystem": attrs.get("subsystem") or obj.get("subsystem"),
                "category": attrs.get("category") or obj.get("category"),
                "start_time": proc.get("start_time"),
            }
        )
    else:
        # Unknown object types still have facts worth showing. Pull out the
        # common scalar/identity fields before keeping the full attributes.
        proc = attrs.get("process_identity") or {}
        user = attrs.get("user_identity") or {}
        summary.update(
            {
                "message": attrs.get("message"),
                "pid": attrs.get("pid") if attrs.get("pid") is not None else proc.get("pid"),
                "process_name": _name_of(attrs.get("process")) or proc.get("name"),
                "path": attrs.get("path"),
                "uid": attrs.get("uid") if attrs.get("uid") is not None else user.get("uid"),
                "user": attrs.get("user") or user.get("username"),
            }
        )
        summary["attributes"] = attrs
    return summary


def _entity_keys(summary: dict[str, Any]) -> dict[str, list[Any]]:
    """Bucket a summary's values into reusable pivot categories."""
    buckets: dict[str, list[Any]] = {
        "processes": [],
        "files": [],
        "users": [],
        "network": [],
        "hashes": [],
        "bundle_ids": [],
        "team_ids": [],
    }
    if summary["kind"] == "process":
        if summary.get("pid") is not None:
            buckets["processes"].append(
                {
                    "pid": summary.get("pid"),
                    "name": summary.get("name"),
                    "path": summary.get("path"),
                    "user": summary.get("user"),
                    "ppid": summary.get("ppid"),
                    "parent": summary.get("parent_name"),
                    "args": summary.get("args"),
                    "signed": summary.get("signed"),
                    "sha256": summary.get("sha256"),
                }
            )
    if summary.get("path"):
        buckets["files"].append(
            {
                "path": summary.get("path"),
                "sha256": summary.get("sha256"),
                "exists": summary.get("exists"),
                "signed": summary.get("signed"),
                "team_id": summary.get("team_id"),
            }
        )
    if summary["kind"] in {"log_event", "event", "log_entry"} and summary.get(
        "process_name"
    ):
        buckets["processes"].append(
            {
                "pid": summary.get("pid"),
                "name": summary.get("process_name"),
                "path": summary.get("process_path"),
                "user": summary.get("user"),
                "subsystem": summary.get("subsystem"),
            }
        )
    if summary.get("user"):
        buckets["users"].append(summary["user"])
    elif summary.get("uid") is not None:
        buckets["users"].append(f"UID {summary['uid']}")
    if summary.get("local_port") or summary.get("remote_port"):
        buckets["network"].append(
            {
                "pid": summary.get("pid"),
                "process_name": summary.get("process_name"),
                "local": f"{summary.get('local_address')}:{summary.get('local_port')}",
                "remote": f"{summary.get('remote_address')}:{summary.get('remote_port')}",
                "state": summary.get("state"),
                "protocol": summary.get("protocol"),
            }
        )
    if summary.get("sha256"):
        buckets["hashes"].append(summary["sha256"])
    if summary.get("bundle_id"):
        buckets["bundle_ids"].append(summary["bundle_id"])
    if summary.get("team_id"):
        buckets["team_ids"].append(summary["team_id"])
    return buckets


def analyse_export(
    payload: dict[str, Any],
    *,
    source_file: str | None = None,
    analysed_at: str | None = None,
) -> dict[str, Any]:
    """Analyse one exported module-result document into a triage-ready report."""
    findings = [f for f in (payload.get("findings") or []) if isinstance(f, dict)]
    evidence = _as_list(payload.get("evidence"))
    observations = [o for o in (payload.get("observations") or []) if isinstance(o, dict)]
    gaps = [g for g in (payload.get("collection_gaps") or []) if isinstance(g, dict)]
    errors = [str(e) for e in _as_list(payload.get("errors"))]
    warnings = [str(w) for w in _as_list(payload.get("warnings"))]

    obs_by_id = {str(o.get("observation_id")): o for o in observations}

    severity_counts = Counter(_enum_value(f.get("severity")) or "UNKNOWN" for f in findings)
    confidence_counts = Counter(
        _enum_value(f.get("confidence")) or "UNKNOWN" for f in findings
    )
    status_counts = Counter(_enum_value(f.get("status")) or "UNKNOWN" for f in findings)

    # ---- enrich each finding with its supporting observations -------------
    enriched_findings: list[dict[str, Any]] = []
    finding_entities: dict[str, list[Any]] = {
        k: [] for k in ("processes", "files", "users", "network", "hashes", "bundle_ids", "team_ids")
    }
    timeline: list[dict[str, Any]] = []

    for finding in findings:
        related_ids = [str(i) for i in _as_list(finding.get("related_observations"))]
        related = [obs_by_id[i] for i in related_ids if i in obs_by_id]
        summaries = [summarize_observation(o) for o in related]
        entity_buckets: dict[str, list[Any]] = {
            k: [] for k in finding_entities
        }
        for summary in summaries:
            for key, values in _entity_keys(summary).items():
                entity_buckets[key].extend(values)
                finding_entities[key].extend(values)

        unsigned = any(s.get("signed") is False for s in summaries)
        missing = any(s.get("exists") is False for s in summaries)

        score = round(
            SEVERITY_POINTS.get(_enum_value(finding.get("severity")), 0)
            * CONFIDENCE_FACTOR.get(_enum_value(finding.get("confidence")), 0.5)
        )
        reasons: list[str] = []
        if unsigned:
            reasons.append("unsigned artifact")
        if missing:
            reasons.append("referenced executable missing")
        if _enum_value(finding.get("severity")) in ("HIGH", "CRITICAL"):
            reasons.append("high-severity rule")
        if not reasons:
            explanation = str(
                finding.get("explanation") or finding.get("description") or "rule match"
            ).strip()
            reasons.append(" ".join(explanation.split())[:140])

        # Professional triage output: keep facts, never copy recommendations
        # from the source finding into the analysis document.
        enriched = {k: v for k, v in finding.items() if k != "recommended_actions"}
        enriched["entities"] = {k: _dedupe(v) for k, v in entity_buckets.items()}
        enriched["supporting_observations"] = summaries
        enriched["triage_score"] = score
        enriched["triage_reasons"] = reasons
        enriched_findings.append(enriched)

        ts = str(finding.get("first_seen") or "")
        timeline.append(
            {
                "timestamp": ts,
                "type": "finding",
                "id": finding.get("finding_id"),
                "title": finding.get("title"),
                "detail": finding.get("description") or finding.get("explanation"),
                "severity": _enum_value(finding.get("severity")),
                "rule_id": finding.get("rule_id"),
                "source": "finding",
            }
        )
        for summary in summaries:
            timeline.append(
                {
                    "timestamp": str(summary.get("timestamp") or ""),
                    "type": "observation",
                    "id": summary.get("observation_id"),
                    "title": summary.get("object_identifier"),
                    "detail": summary.get("message") or summary.get("path"),
                    "actor": summary.get("process_name") or summary.get("user"),
                    "kind": summary.get("kind"),
                    "event_type": summary.get("event_type"),
                    "source": summary.get("source"),
                    "related_finding": finding.get("finding_id"),
                }
            )

    def _rank(f: dict[str, Any]) -> tuple[int, int, str]:
        severity = _enum_value(f.get("severity"))
        confidence = _enum_value(f.get("confidence"))
        return (
            SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER),
            CONFIDENCE_ORDER.index(confidence) if confidence in CONFIDENCE_ORDER else len(CONFIDENCE_ORDER),
            str(f.get("finding_id") or ""),
        )

    enriched_findings.sort(key=_rank)
    timeline.sort(key=lambda e: e.get("timestamp") or "")

    # ---- global pivot inventory -------------------------------------------
    all_entity_buckets: dict[str, list[Any]] = {k: [] for k in finding_entities}
    notable_observations: list[dict[str, Any]] = []
    for obs in observations:
        summary = summarize_observation(obs)
        if summary["kind"] in INTERESTING_TYPES:
            notable_observations.append(summary)
        for key, values in _entity_keys(summary).items():
            all_entity_buckets[key].extend(values)

    entities: dict[str, Any] = {}
    for key, values in all_entity_buckets.items():
        unique = _dedupe(values)
        entities[key] = {
            "count": len(unique),
            "items": unique[:MAX_TOTAL_ITEMS],
            "truncated": len(unique) > MAX_TOTAL_ITEMS,
        }

    # Combine finding-derived and all-observation entries, deduped by event identity.
    seen_events: set[str] = set()
    combined_timeline: list[dict[str, Any]] = []
    for event in timeline:
        key = (
            f"{event.get('timestamp')}|{event.get('type')}|"
            f"{event.get('title') or event.get('id')}"
        )
        if key not in seen_events:
            seen_events.add(key)
            combined_timeline.append(event)
    timeline_result = {
        "count": len(combined_timeline),
        "events": combined_timeline[:MAX_TOTAL_ITEMS],
        "truncated": len(combined_timeline) > MAX_TOTAL_ITEMS,
    }

    # ---- findings by rule --------------------------------------------------
    groups: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        groups.setdefault(str(finding.get("rule_id") or "UNKNOWN"), []).append(finding)
    findings_by_rule = [
        {
            "rule_id": rule,
            "count": len(group),
            "max_severity": min(
                (_enum_value(f.get("severity")) for f in group),
                key=lambda s: SEVERITY_ORDER.index(s)
                if s in SEVERITY_ORDER
                else len(SEVERITY_ORDER),
                default="UNKNOWN",
            ),
            "titles": sorted({str(f.get("title") or "") for f in group}),
        }
        for rule, group in sorted(groups.items())
    ]

    raw_score = sum(f["triage_score"] for f in enriched_findings)
    score = min(100, raw_score)

    unsigned_count = sum(1 for f in enriched_findings if "unsigned artifact" in f["triage_reasons"])
    missing_count = sum(
        1 for f in enriched_findings if "referenced executable missing" in f["triage_reasons"]
    )

    assessment_reasons: list[str] = []
    if enriched_findings:
        breakdown = ", ".join(
            f"{count} {sev}"
            for sev, count in severity_counts.most_common()
            if count
        )
        assessment_reasons.append(
            f"{len(enriched_findings)} finding(s) recorded ({breakdown})"
        )
    if unsigned_count:
        assessment_reasons.append(f"{unsigned_count} finding(s) involve unsigned artifacts")
    if missing_count:
        assessment_reasons.append(f"{missing_count} finding(s) reference a missing executable")
    if errors or gaps:
        assessment_reasons.append(
            f"collection incomplete: {len(errors)} error(s), {len(gaps)} gap(s)"
        )
    if not assessment_reasons:
        assessment_reasons.append("no findings; collection completed without reported errors")

    return {
        "schema": SCHEMA,
        "analysed_at": analysed_at,
        "source_file": source_file,
        "source": {
            "module_id": payload.get("module_id"),
            "module_version": payload.get("module_version"),
            "status": _enum_value(payload.get("status")) or None,
            "overall": _enum_value(payload.get("overall")) or None,
            "started_at": payload.get("started_at"),
            "completed_at": payload.get("completed_at"),
        },
        "assessment": {
            "priority": _risk_level(score),
            "score": score,
            "reasons": assessment_reasons,
            "scoring_method": (
                "sum of severity points (CRITICAL 40, HIGH 25, MEDIUM 12, LOW 5, INFO 0) "
                "x confidence factor (HIGH 1.0, MEDIUM 0.75, LOW 0.5), capped at 100"
            ),
        },
        "summary": {
            "total_findings": len(findings),
            "severity_counts": {
                level: severity_counts.get(level, 0) for level in SEVERITY_ORDER
            },
            "confidence_counts": {
                level: confidence_counts.get(level, 0) for level in CONFIDENCE_ORDER
            },
            "status_counts": dict(sorted(status_counts.items())),
            "evidence_count": len(evidence),
            "observation_count": len(observations),
            "collection_gap_count": len(gaps),
            "error_count": len(errors),
            "warning_count": len(warnings),
            "unsigned_finding_count": unsigned_count,
            "missing_executable_finding_count": missing_count,
        },
        "findings": enriched_findings,
        "findings_by_rule": findings_by_rule,
        "entities": entities,
        "timeline": timeline_result,
        "coverage": {
            "complete": not (gaps or errors or warnings),
            "collection_gaps": gaps,
            "errors": errors,
            "warnings": warnings,
            "statistics": payload.get("statistics") or {},
            "interpretation": (
                "Absence of findings does not establish absence of activity; conclusions "
                "are bounded by the collection gaps and errors recorded above."
            ),
        },
    }
