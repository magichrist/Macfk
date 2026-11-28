"""PersistenceHunter module entry point implementing the SecurityModule protocol.

Implements First.md Module 05: read-only investigation of macOS persistence
mechanisms. Public entry points expected by the Module Manager:
- :func:`create_module` (preferred) or module-level :data:`MODULE`.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

from core.contracts import (
    CollectionGap,
    Evidence,
    Finding,
    ModuleResult,
    ModuleStatus,
)
from core.contracts.enums import Confidence, IntegrityStatus, Severity

from .collector import collect
from .detections import PersistenceDetections
from .models import PersistenceOutcome
from .normalizer import MODULE_ID, normalize_outcome

MODULE_VERSION = "1.0.0"

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = Path(__file__).with_name("config.yaml")

# Agent-00 owned scheduling-auditor building block (scripts/).
# scripts/ is not a package, so make it importable the same way its own
# tests do: add scripts/ to sys.path once, defensively only when absent.
_SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

try:
    from scheduling_auditor import collect_entries, evaluate, load_rule
except Exception:
    collect_entries = evaluate = load_rule = None  # type: ignore[assignment]


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _load_config() -> dict[str, Any]:
    import yaml

    defaults = {
        "collection": {
            "sources": [
                "launchd_plists",
                "launchctl_list",
                "cron",
                "at",
                "login_items",
                "shell_startup",
                "system_extensions",
                "configuration_profiles",
                "running_process_match",
            ],
            "timeout_seconds": 60,
        },
        "detection": {"enabled": True},
    }
    if not CONFIG_PATH.is_file():
        return defaults
    try:
        data = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
    except Exception:
        return defaults
    if not isinstance(data, dict):
        return defaults
    merged: dict[str, Any] = {}
    for key in ("collection", "detection"):
        merged[key] = dict(defaults.get(key, {}))
        if isinstance(data.get(key), dict):
            merged[key].update(data[key])
    return merged


class PersistenceHunter:
    """Read-only persistence investigator."""

    def __init__(self) -> None:
        self.module_id = MODULE_ID
        self.module_version = MODULE_VERSION

    def _scheduling_auditor_findings(self) -> list[Finding]:
        """Evaluate the scheduling-auditor building block and map matches to findings.

        Read-only: loads the frozen rule from scripts/scheduling_auditor_rule.yaml,
        snapshots launchd/cron scheduling state, evaluates the rule's conditions,
        and maps each match to a PersistenceHunter Finding. Never modifies the
        system and never crashes the module.
        """
        if load_rule is None or collect_entries is None or evaluate is None:
            return []
        try:
            rule = load_rule()
            entries = collect_entries()
            raw_findings = evaluate(rule, entries)
        except Exception:
            return []

        now = _utc_now()
        findings: list[Finding] = []
        for index, raw in enumerate(raw_findings):
            findings.append(
                Finding(
                    finding_id=f"sched-{raw.get('rule_id', 'MAC-PERSIST-SCHED-001')}-{index}",
                    rule_id=raw.get("rule_id", "MAC-PERSIST-SCHED-001"),
                    module_id=self.module_id,
                    title=raw.get("rule_name")
                    or raw.get("rule_id", "MAC-PERSIST-SCHED-001"),
                    description=raw.get("explanation", ""),
                    severity=Severity(raw.get("severity", "MEDIUM")),
                    confidence=Confidence(rule.get("confidence", "MEDIUM")),
                    status="new",
                    first_seen=now,
                    explanation=raw.get("explanation", ""),
                )
            )
        return findings

    # ------------------------------------------------------------------ protocol

    def describe(self) -> dict[str, Any]:
        """Return static module metadata (First.md §5.3)."""
        return {
            "id": self.module_id,
            "name": "PersistenceHunter",
            "version": self.module_version,
            "description": (
                "Read-only investigation of macOS persistence mechanisms: "
                "launchd jobs (LaunchAgents/LaunchDaemons), cron and at jobs, "
                "login items, shell startup files, system extensions, and "
                "configuration profiles."
            ),
            "platform": {"os": "macos", "architectures": ["arm64", "x86_64"]},
            "execution": {"mode": "snapshot", "read_only": True, "timeout": 180},
            "permissions": {
                "root": "optional",
                "full_disk_access": "optional",
                "notes": (
                    "Root and Full Disk Access are optional. Without them, "
                    "protected persistence sources are reported as collection "
                    "gaps and the module reports PARTIAL instead of failing."
                ),
            },
            "dependencies": [],
            "outputs": ["observation", "finding", "evidence_reference"],
            "read_only": True,
            "rules_dir": str(REPO_ROOT / "rules" / "persistence"),
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any] | None = None
    ) -> ModuleResult:
        """Execute PersistenceHunter and return a schema-valid ModuleResult."""
        options = options or {}
        context = dict(context)
        context.setdefault("module_id", self.module_id)
        context.setdefault("module_version", self.module_version)
        started_at = context.get("started_at") or _utc_now()

        config = _load_config()
        collect_options: dict[str, Any] = dict(config.get("collection", {}))
        collect_options["fixture_dir"] = options.get("fixture_dir")

        detection_enabled = (
            bool(
                options.get("detection", config.get("detection", {})).get(
                    "enabled", True
                )
            )
            if False
            else bool(
                (options.get("detection") or config.get("detection", {})).get(
                    "enabled", True
                )
            )
        )

        gaps: list[CollectionGap] = []
        errors: list[str] = []
        warnings: list[str] = []

        # ------------------------------------------------------------------ collect
        try:
            outcome: PersistenceOutcome = await collect(context, collect_options)
        except Exception as exc:
            errors.append(f"collection failed: {type(exc).__name__}: {exc}")
            outcome = PersistenceOutcome()

        gaps.extend(
            CollectionGap(
                resource=gap.get("resource", "unknown"),
                reason=gap.get("reason", "collection unavailable"),
                required_permission=gap.get("required_permission"),
            )
            for gap in outcome.gaps
        )
        errors.extend(outcome.errors)

        # ------------------------------------------------------------------ normalize
        observations, collected_evidence = normalize_outcome(
            outcome, self.module_id, self.module_version
        )

        # ------------------------------------------------------------------ detect
        findings: list = []
        if detection_enabled:
            try:
                detections = PersistenceDetections()
                if not detections.available:
                    warnings.append(
                        f"persistence detection rules unavailable: {detections.load_error or 'unknown error'}"
                    )
                else:
                    findings = detections.evaluate_many(observations)
                    warnings.extend(
                        f"rejected rule {path}: {message}"
                        for path, message in detections.rejected_rules
                    )
            except Exception as exc:
                errors.append(f"detection failed: {type(exc).__name__}: {exc}")

        # ------------------------------------------------------------------ scheduling auditor (agent-00 building block)
        if detection_enabled:
            findings.extend(self._scheduling_auditor_findings())

        # ------------------------------------------------------------------ evidence (hash references only)
        evidence: list[Evidence] = list(collected_evidence)
        now = _utc_now()
        for item in outcome.items:
            try:
                digest = sha256(Path(item.source_path).read_bytes()).hexdigest()
                evidence.append(
                    Evidence(
                        evidence_id=f"ev:{digest[:16]}",
                        source=self.module_id,
                        original_path=item.source_path,
                        collected_path=item.source_path,
                        sha256=digest,
                        size=Path(item.source_path).stat().st_size,
                        collected_at=now,
                        collection_method="hash_reference",
                        tool_version=self.module_version,
                        metadata={
                            "source_type": "launchd_plist",
                            "label": item.label,
                        },
                        integrity_status=IntegrityStatus.UNVERIFIED,
                    )
                )
            except OSError:
                continue

        # ------------------------------------------------------------------ assemble result
        warnings.extend(errors)
        status = ModuleStatus.PARTIAL if gaps or errors else ModuleStatus.SUCCESS

        return ModuleResult(
            module_id=self.module_id,
            module_version=self.module_version,
            started_at=started_at,
            completed_at=_utc_now(),
            status=status,
            observations=list(observations),
            findings=list(findings),
            evidence=evidence,
            warnings=warnings,
            errors=errors,
            collection_gaps=list(gaps),
            statistics={
                "persistence_items": len(outcome.items),
                "cron_jobs": len(outcome.cron),
                "at_jobs": len(outcome.at_jobs),
                "observations": len(observations),
                "findings": len(findings),
                "collection_gaps": len(gaps),
            },
        )


def create_module() -> PersistenceHunter:
    """Factory used by the Module Manager to instantiate this module."""
    return PersistenceHunter()


MODULE = PersistenceHunter()
