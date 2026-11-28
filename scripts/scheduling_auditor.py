#!/usr/bin/env python3
"""Scheduling-auditor detection module (agent-00 owned).

Audits macOS scheduling persistence mechanisms -- launchd jobs and cron
entries -- for suspicious configuration. The module only READS scheduling
state; it never modifies the system.

Provides:
  * collect_entries()  -- read-only snapshot of launchd jobs + cron entries
  * evaluate(rule, entries)  -- declarative condition evaluator
  * load_rule(path)    -- load + schema-validate a detection-rule YAML
  * audit()            -- collect + evaluate the built-in rule

Intended as a reusable detection building block that the PersistenceHunter
module owner (agent-03) imports and wires into modules/persistence_hunter/.
The detection rule lives at scripts/scheduling_auditor_rule.yaml and is
scoped to the persistence_hunter module.

Detection logic stays in Python (executable code) and the rule stays
declarative YAML with no embedded code, consistent with First.md §7.1 and
ADR-0002 ("Do not implement arbitrary executable Python code inside external
detection rules").
"""

from __future__ import annotations

import json
import os
import plistlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "schemas" / "detection_rule.schema.json"
DEFAULT_RULE_PATH = REPO_ROOT / "scripts" / "scheduling_auditor_rule.yaml"

# Read-only locations inspected for scheduling persistence. Nothing here is
# ever written by this module.
LAUNCHD_DIRS = [
    Path("/Library/LaunchAgents"),
    Path("/Library/LaunchDaemons"),
    Path(os.path.expanduser("~/Library/LaunchAgents")),
    Path("/System/Library/LaunchDaemons"),
]
CRON_DIRS = [
    Path("/etc/cron.d"),
    Path("/etc/cron.daily"),
    Path("/etc/cron.hourly"),
    Path("/etc/cron.weekly"),
    Path("/etc/cron.monthly"),
]


@dataclass
class SchedulingEntry:
    """A normalized scheduling persistence entry (read-only snapshot)."""

    source: str  # "launchd" | "cron"
    label: str  # job label / cron file name
    executable_path: str  # referenced executable path ("" when unknown)
    plist_path: str | None = None  # source plist path (launchd only)
    world_writable: bool = False
    run_at_load: bool = False
    enabled: bool = True
    raw: dict[str, Any] = field(default_factory=dict)


def load_rule(path: str | Path = DEFAULT_RULE_PATH) -> dict[str, Any]:
    """Load a detection-rule YAML and validate it against the frozen schema."""
    with open(SCHEMA_PATH, encoding="utf-8") as fh:
        schema = json.load(fh)
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: detection rule must be a mapping")
    jsonschema.validate(data, schema)
    return data


def _match_leaf(value: Any, operator: str, expected: Any) -> bool:
    if operator == "equals":
        return value == expected
    if operator == "is_under":
        return isinstance(value, str) and Path(value).is_relative_to(Path(expected))
    if operator == "is_not_under":
        return isinstance(value, str) and not Path(value).is_relative_to(Path(expected))
    if operator == "contains":
        return isinstance(value, str) and expected in value
    if operator == "exists":
        return value is not None and value != ""
    raise ValueError(f"unknown operator: {operator!r}")


def _evaluate_branch(branch: dict[str, Any], entry_fields: dict[str, Any]) -> bool:
    if "field" in branch:
        field = branch["field"]
        operator = branch.get("operator", "equals")
        expected = branch.get("value")
        value = entry_fields.get(field)
        return _match_leaf(value, operator, expected)
    for combinator, branches in branch.items():
        if combinator == "all":
            return all(_evaluate_branch(b, entry_fields) for b in branches)
        if combinator == "any":
            return any(_evaluate_branch(b, entry_fields) for b in branches)
    raise ValueError(f"malformed condition branch: {branch!r}")


def _evaluate_conditions(conditions: dict[str, Any], entry: SchedulingEntry) -> bool:
    entry_fields = {
        "source": entry.source,
        "label": entry.label,
        "executable.path": entry.executable_path,
        "plist.path": entry.plist_path or "",
        "plist.world_writable": entry.world_writable,
        "run_at_load": entry.run_at_load,
        "enabled": entry.enabled,
    }
    for combinator, branches in conditions.items():
        if combinator == "all":
            if not all(_evaluate_branch(b, entry_fields) for b in branches):
                return False
        elif combinator == "any":
            if not any(_evaluate_branch(b, entry_fields) for b in branches):
                return False
        else:
            raise ValueError(f"unknown combinator: {combinator!r}")
    return True


def evaluate(
    rule: dict[str, Any], entries: list[SchedulingEntry]
) -> list[dict[str, Any]]:
    """Return a finding for every entry matching the rule's conditions."""
    conditions = rule.get("conditions", {})
    findings: list[dict[str, Any]] = []
    for entry in entries:
        if _evaluate_conditions(conditions, entry):
            findings.append(
                {
                    "rule_id": rule.get("id"),
                    "rule_name": rule.get("name"),
                    "source": entry.source,
                    "label": entry.label,
                    "executable_path": entry.executable_path,
                    "severity": rule.get("severity"),
                    "explanation": rule.get("explanation"),
                }
            )
    return findings


def _read_plist(path: Path) -> dict[str, Any] | None:
    try:
        with path.open("rb") as fh:
            data = plistlib.load(fh)
    except Exception:  # unreadable or malformed plist -> skip
        return None
    return data if isinstance(data, dict) else None


def _is_world_writable(path: Path) -> bool:
    try:
        return bool(path.stat().st_mode & 0o002)
    except OSError:
        return False


def _extract_cron_executable(path: Path) -> str:
    """Best-effort extraction of the executable referenced by a cron file."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        if "=" in parts[0]:  # environment assignment, not a scheduled command
            continue
        if len(parts) >= 6:
            command = " ".join(parts[5:])
            return command.split()[0] if command else ""
    return ""


def collect_entries() -> list[SchedulingEntry]:
    """Read-only snapshot of launchd jobs and cron entries.

    Never writes to the system. Returns an empty list gracefully when
    directories are absent or unreadable.
    """
    entries: list[SchedulingEntry] = []
    for directory in LAUNCHD_DIRS:
        if not directory.is_dir():
            continue
        for plist_path in sorted(directory.glob("*.plist")):
            data = _read_plist(plist_path)
            if data is None:
                continue
            label = str(data.get("Label", plist_path.stem))
            program = data.get("Program") or data.get("ProgramArguments")
            executable_path = ""
            if isinstance(program, str):
                executable_path = program
            elif isinstance(program, list) and program:
                executable_path = str(program[0])
            entries.append(
                SchedulingEntry(
                    source="launchd",
                    label=label,
                    executable_path=executable_path,
                    plist_path=str(plist_path),
                    world_writable=_is_world_writable(plist_path),
                    run_at_load=bool(data.get("RunAtLoad", False)),
                    enabled=not bool(data.get("Disabled", False)),
                    raw=data,
                )
            )
    for directory in CRON_DIRS:
        if not directory.is_dir():
            continue
        for entry_path in sorted(directory.iterdir()):
            if entry_path.is_dir():
                continue
            entries.append(
                SchedulingEntry(
                    source="cron",
                    label=entry_path.name,
                    executable_path=_extract_cron_executable(entry_path),
                    world_writable=_is_world_writable(entry_path),
                    raw={},
                )
            )
    return entries


def audit() -> list[dict[str, Any]]:
    """Collect scheduling entries and evaluate the built-in detection rule."""
    return evaluate(load_rule(), collect_entries())


if __name__ == "__main__":
    import sys

    findings = audit()
    print(json.dumps(findings, indent=2))
    sys.exit(1 if findings else 0)
