"""Offline, asset-centric diff of two MacSOC module-result exports.

The diff never calls the host and never modifies either input. It compares
*assets* (object_identifier / content fingerprint), not UUIDs or timestamps:
a new run with the same assets but fresh random IDs is reported as unchanged.

The result carries both the raw differences and an analyst layer: plain-language
change descriptions, asset pivots by category, and suggested follow-ups from the
findings that appeared or changed.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from typing import Any

# Fields that legitimately change on every run and carry no asset meaning.
VOLATILE_FIELDS = frozenset(
    {
        "observation_id",
        "finding_id",
        "evidence_id",
        "timestamp",
        "started_at",
        "completed_at",
        "first_seen",
        "last_seen",
        "collected_at",
        "duration_seconds",
        "related_observations",
        "evidence_references",
        "raw_attributes",
    }
)
MAX_SAMPLES = 20
# Integrity digests change on every run because raw snapshots carry timestamps;
# showing them as a "change" is noise, not intel. Raw JSON still contains them.
VOLATILE_STATISTICS = frozenset({"snapshot_hashes"})

_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$")
_MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_USB_ID = re.compile(r"^0x[0-9a-fA-F]{4}:0x[0-9a-fA-F]{4}$")
_HEX_ID = re.compile(r"^[0-9a-fA-F]{32,64}$")


def _digest(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def _document(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(
            f"{label} export must be a JSON object, got {type(value).__name__}"
        )
    return dict(value)


def _items(doc: Mapping[str, Any], key: str) -> list[Any]:
    value = doc.get(key)
    return list(value) if isinstance(value, list) else []


def _flatten(value: Any, prefix: str = "", depth: int = 0) -> dict[str, Any]:
    """Flatten nested mappings into dotted keys for readable field deltas."""
    if isinstance(value, Mapping) and depth < 2 and value:
        result: dict[str, Any] = {}
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            result.update(_flatten(child, path, depth + 1))
        return result
    return {prefix: value} if prefix else {}


def _field_changes(old: Any, new: Any) -> dict[str, dict[str, Any]]:
    before = _flatten(old)
    after = _flatten(new)
    changes: dict[str, dict[str, Any]] = {}
    for key in sorted(set(before) | set(after)):
        segments = key.split(".")
        if segments[0] in VOLATILE_FIELDS or segments[-1] in VOLATILE_FIELDS:
            continue
        old_value, new_value = before.get(key), after.get(key)
        if old_value != new_value:
            changes[key] = {"old": old_value, "new": new_value}
    return changes


def _observation_key(observation: Mapping[str, Any]) -> str:
    object_type = str(observation.get("object_type") or "unknown")
    source = str(observation.get("source") or "")
    identifier = observation.get("object_identifier")
    if identifier:
        return f"{object_type}|{source}|{identifier}"
    # Modules that emit random observation IDs still compare by content.
    return f"{object_type}|{source}|fp:{_digest(observation.get('attributes') or {})}"


def _finding_key(finding: Mapping[str, Any], id_map: Mapping[str, str]) -> str:
    rule = str(finding.get("rule_id") or "")
    title = str(finding.get("title") or "")
    related = sorted(
        id_map.get(str(oid), str(oid))
        for oid in _items(finding, "related_observations")
    )
    if related:
        return f"{rule}|{title}|" + "|".join(related)
    return f"{rule}|{title}|fp:{_digest(finding.get('description') or '')}"


def _evidence_key(evidence: Mapping[str, Any]) -> str:
    sha = evidence.get("sha256")
    if sha:
        return f"sha256:{sha}"
    if evidence.get("collected_path"):
        return f"path:{evidence['collected_path']}"
    return f"id:{evidence.get('evidence_id') or _digest(evidence)}"


def _finding_view(
    finding: Mapping[str, Any], id_map: Mapping[str, str]
) -> dict[str, Any]:
    """Finding document plus resolved asset identifiers for human output."""
    resolved = {
        id_map.get(str(oid), str(oid)).split("|", 2)[-1]
        for oid in _items(finding, "related_observations")
    }
    view = dict(finding)
    view["assets"] = sorted(resolved)
    return view


def _gap_key(gap: Mapping[str, Any]) -> str:
    return str(gap.get("resource") or _digest(gap))


def _compare(
    old_items: Iterable[Any],
    new_items: Iterable[Any],
    key_fn,
) -> dict[str, list[Any]]:
    old_map = {key_fn(item): item for item in old_items}
    new_map = {key_fn(item): item for item in new_items}
    added = [new_map[key] for key in sorted(set(new_map) - set(old_map))]
    removed = [old_map[key] for key in sorted(set(old_map) - set(new_map))]
    changed: list[dict[str, Any]] = []
    for key in sorted(set(old_map) & set(new_map)):
        changes = _field_changes(old_map[key], new_map[key])
        if changes:
            changed.append(
                {
                    "key": key,
                    "old": old_map[key],
                    "new": new_map[key],
                    "changes": changes,
                    "description": describe_changes(changes),
                }
            )
    return {"added": added, "removed": removed, "changed": changed}


def _compact(value: Any, limit: int = 72) -> str:
    text = " ".join(str(value).split())
    if isinstance(value, bool):
        text = "yes" if value else "no"
    if value is None:
        text = "—"
    return text if len(text) <= limit else text[: limit - 1] + "…"


def describe_changes(changes: Mapping[str, Any]) -> str:
    """Plain-language, analyst-facing description of a set of field deltas."""
    parts: list[str] = []
    for field, pair in changes.items():
        label = field.split(".")[-1].replace("_", " ")
        old, new = pair["old"], pair["new"]
        if isinstance(old, bool) or isinstance(new, bool):
            parts.append(
                f"{label}: {'yes' if new else 'no'} (was {'yes' if old else 'no'})"
            )
        else:
            parts.append(f"{label}: {_compact(old)} → {_compact(new)}")
    return "; ".join(parts)


def _asset_category(identifier: str) -> str:
    if _IPV4.match(identifier):
        return "ip_endpoint" if ":" in identifier else "ip_address"
    if _MAC.match(identifier):
        return "mac_address"
    if _UUID.match(identifier) or _HEX_ID.match(identifier):
        return "uuid"
    if _USB_ID.match(identifier):
        return "usb_id"
    if identifier.startswith("/") or "\\" in identifier:
        return "file_path"
    if identifier.isdigit():
        return "pid"
    return "identifier"


def _sample(items: Iterable[str]) -> dict[str, Any]:
    values = sorted({str(item) for item in items})
    return {
        "count": len(values),
        "items": values[:MAX_SAMPLES],
        "truncated": len(values) > MAX_SAMPLES,
    }


def _assets(observation_diff: Mapping[str, list[Any]]) -> dict[str, dict[str, Any]]:
    """Group changed assets by pivot type for the human view."""
    buckets: dict[str, dict[str, list[str]]] = {}
    for kind in ("added", "removed"):
        for observation in observation_diff[kind]:
            identifier = str(
                observation.get("object_identifier") or _digest(observation)
            )
            category = _asset_category(identifier)
            buckets.setdefault(category, {"added": [], "removed": [], "changed": []})
            buckets[category][kind].append(identifier)
    for entry in observation_diff["changed"]:
        observation = entry["new"] or entry["old"]
        identifier = str(observation.get("object_identifier") or entry["key"])
        category = _asset_category(identifier)
        buckets.setdefault(category, {"added": [], "removed": [], "changed": []})
        buckets[category]["changed"].append(identifier)
    return {
        category: {
            kind: _sample(values[kind]) for kind in ("added", "removed", "changed")
        }
        for category, values in sorted(buckets.items())
    }


def _followups(
    finding_diff: Mapping[str, list[Any]], asset_diff: Mapping[str, Any]
) -> list[str]:
    actions: list[str] = []
    for finding in finding_diff["added"] + finding_diff["changed"]:
        for action in finding.get("recommended_actions") or []:
            text = str(action).strip()
            if text and text not in actions:
                actions.append(text)
    for category, data in asset_diff.items():
        samples = data["added"].get("items") or []
        if samples:
            actions.append(
                f"Baseline the new {category.replace('_', ' ')} asset(s), e.g. {samples[0]}"
            )
        closed = data["removed"].get("items") or []
        if closed:
            actions.append(
                f"Confirm the {category.replace('_', ' ')} asset(s) were removed as expected, "
                f"e.g. {closed[0]}"
            )
    return actions[:MAX_SAMPLES]


def _headline(summary: Mapping[str, Any]) -> str:
    obs, findings = summary["observations"], summary["findings"]
    parts = [
        f"{obs['added']} asset(s) added",
        f"{obs['removed']} removed",
        f"{obs['changed']} changed",
        f"{findings['added']} finding(s) opened",
        f"{findings['removed']} closed",
    ]
    if all(value == 0 for group in (obs, findings) for value in group.values()):
        return "No asset or finding changes between the two snapshots"
    return ", ".join(parts)


def diff_exports(
    old: Any,
    new: Any,
    *,
    old_source: str = "old",
    new_source: str = "new",
) -> dict[str, Any]:
    """Compare two exported module-result documents.

    Raises ``ValueError`` for non-object documents. All other shapes are
    tolerated: a missing section simply compares as empty.
    """
    before, after = _document(old, "old"), _document(new, "new")
    old_observations = _items(before, "observations")
    new_observations = _items(after, "observations")

    old_id_map = {
        str(obs.get("observation_id")): _observation_key(obs)
        for obs in old_observations
        if isinstance(obs, Mapping)
    }
    new_id_map = {
        str(obs.get("observation_id")): _observation_key(obs)
        for obs in new_observations
        if isinstance(obs, Mapping)
    }

    observation_diff = _compare(
        old_observations,
        new_observations,
        lambda item: (
            _observation_key(item) if isinstance(item, Mapping) else _digest(item)
        ),
    )
    # Resolve observation IDs from either snapshot so findings stay matched
    # even when both runs generated different random UUIDs.
    id_map = {**old_id_map, **new_id_map}
    finding_diff = _compare(
        _items(before, "findings"),
        _items(after, "findings"),
        lambda item: (
            _finding_key(item, id_map) if isinstance(item, Mapping) else _digest(item)
        ),
    )
    for kind in ("added", "removed"):
        finding_diff[kind] = [
            _finding_view(item, id_map) if isinstance(item, Mapping) else item
            for item in finding_diff[kind]
        ]
    for entry in finding_diff["changed"]:
        for side in ("old", "new"):
            if isinstance(entry[side], Mapping):
                entry[side] = _finding_view(entry[side], id_map)
        entry["assets"] = entry["new"].get("assets") or entry["old"].get("assets") or []

    evidence_diff = _compare(
        _items(before, "evidence"),
        _items(after, "evidence"),
        lambda item: (
            _evidence_key(item) if isinstance(item, Mapping) else _digest(item)
        ),
    )
    gap_diff = _compare(
        _items(before, "collection_gaps"),
        _items(after, "collection_gaps"),
        lambda item: _gap_key(item) if isinstance(item, Mapping) else _digest(item),
    )
    error_diff = _compare(
        _items(before, "errors"), _items(after, "errors"), lambda item: str(item)
    )
    warning_diff = _compare(
        _items(before, "warnings"), _items(after, "warnings"), lambda item: str(item)
    )

    old_stats = before.get("statistics") or {}
    new_stats = after.get("statistics") or {}
    stats_diff: list[dict[str, Any]] = []
    if isinstance(old_stats, Mapping) and isinstance(new_stats, Mapping):
        for name in sorted(set(old_stats) | set(new_stats)):
            if name in VOLATILE_STATISTICS:
                continue
            old_value, new_value = old_stats.get(name), new_stats.get(name)
            if old_value == new_value:
                continue
            entry: dict[str, Any] = {"name": name, "old": old_value, "new": new_value}
            if (
                isinstance(old_value, (int, float))
                and not isinstance(old_value, bool)
                and isinstance(new_value, (int, float))
                and not isinstance(new_value, bool)
            ):
                entry["delta"] = new_value - old_value
            stats_diff.append(entry)

    summary = {
        "observations": {kind: len(items) for kind, items in observation_diff.items()},
        "findings": {kind: len(items) for kind, items in finding_diff.items()},
        "evidence": {kind: len(items) for kind, items in evidence_diff.items()},
        "collection_gaps": {kind: len(items) for kind, items in gap_diff.items()},
        "errors": {kind: len(items) for kind, items in error_diff.items()},
        "warnings": {kind: len(items) for kind, items in warning_diff.items()},
    }
    summary["unchanged"] = (
        all(
            count == 0
            for group in summary.values()
            if isinstance(group, dict)
            for count in group.values()
        )
        and not stats_diff
        and before.get("status") == after.get("status")
    )
    summary["headline"] = _headline(summary)

    assets = _assets(observation_diff)
    notes: list[str] = []
    old_module, new_module = before.get("module_id"), after.get("module_id")
    if old_module and new_module and old_module != new_module:
        notes.append(
            f"Different modules ({old_module} vs {new_module}): compare assets, not module identity."
        )
    notes.append(
        "Assets are matched by identifier/content fingerprint. UUID and timestamp "
        "changes alone are never reported as differences."
    )

    return {
        "source": {
            "old": old_source,
            "new": new_source,
            "old_module_id": old_module,
            "new_module_id": new_module,
            "old_started_at": before.get("started_at"),
            "new_started_at": after.get("started_at"),
            "old_completed_at": before.get("completed_at"),
            "new_completed_at": after.get("completed_at"),
        },
        "status": {
            "old": before.get("status") or before.get("overall"),
            "new": after.get("status") or after.get("overall"),
        },
        "summary": summary,
        "observations": observation_diff,
        "findings": finding_diff,
        "evidence": evidence_diff,
        "statistics": stats_diff,
        "collection_gaps": gap_diff,
        "errors": {"added": error_diff["added"], "removed": error_diff["removed"]},
        "warnings": {
            "added": warning_diff["added"],
            "removed": warning_diff["removed"],
        },
        "assets": assets,
        "pivots": {
            category: {kind: data[kind] for kind in ("added", "removed", "changed")}
            for category, data in assets.items()
        },
        "followups": _followups(finding_diff, assets),
        "notes": notes,
    }
