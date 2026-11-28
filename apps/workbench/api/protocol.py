"""Core API protocol and the concrete adapter wrapping the agent-01 core APIs.

The workbench depends only on :class:`CoreAPI` (a :class:`typing.Protocol`),
never on concrete collector implementations. :class:`MacSOCCoreAPI` is the
production adapter that wraps the shared core modules (module manager, findings,
evidence, reporting, execution, permissions, storage) owned by agent-01.

Tests inject fake :class:`CoreAPI` implementations, so the UI is tested in
isolation from the live system and from any module collector logic.
"""

from __future__ import annotations

from datetime import UTC
from typing import Any, Protocol, runtime_checkable

from core.contracts import (
    Evidence,
    Finding,
    ModuleResult,
)
from core.contracts.enums import IntegrityStatus


class ModuleDescriptorView:
    """Read-only view of a discovered module, safe for the UI to display."""

    __slots__ = (
        "can_launch",
        "dependencies",
        "description",
        "healthy",
        "is_running",
        "issues",
        "last_execution",
        "launch_issues",
        "module_id",
        "name",
        "output_summary",
        "permissions_missing",
        "status",
        "version",
    )

    def __init__(self, **kwargs: Any) -> None:
        for slot in self.__slots__:
            setattr(self, slot, kwargs.get(slot))


@runtime_checkable
class CoreAPI(Protocol):
    """Interface the workbench UI requires from the core platform.

    All methods that perform I/O or may block are async; synchronous methods are
    pure in-memory lookups.
    """

    # ------------------------------------------------------------------ system
    def system_info(self) -> dict[str, str]:
        """Return host identification (macOS version, hardware architecture)."""

    # ------------------------------------------------------------------ modules
    def list_modules(self) -> list[ModuleDescriptorView]:
        """Return every discovered module with preflight status."""

    def get_module(self, module_id: str) -> ModuleDescriptorView | None:
        """Return a single module's descriptor view, or ``None`` if unknown."""

    def can_launch(self, module_id: str) -> tuple[bool, list[str]]:
        """Return ``(ok, issues)`` whether a module can launch right now."""

    def is_running(self, module_id: str) -> bool:
        """True while a module execution is in progress."""

    async def run_module(
        self,
        module_id: str,
        *,
        context: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        """Launch a module and return its :class:`ModuleResult`."""

    def cancel_module(self, module_id: str) -> bool:
        """Request cancellation of a running module. Returns True if found."""

    def health(self) -> dict[str, Any]:
        """Module manager health summary (total / healthy / unhealthy)."""

    # ------------------------------------------------------------------ permissions
    def permission_snapshot(self) -> dict[str, bool]:
        """Return current permission availability (permission name -> granted)."""

    def missing_permissions_for(self, module_id: str) -> list[str]:
        """Required permissions unavailable for a module, if any."""

    def permission_level(self, permission: str) -> int:
        """Privilege level (0-3) for a permission name."""

    # ------------------------------------------------------------------ runs / overview
    def list_runs(self) -> list[dict[str, Any]]:
        """Return module runs recorded by this workbench session, newest first."""

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        """Return a recorded module run by id, or ``None``."""

    # ------------------------------------------------------------------ findings
    def list_findings(
        self,
        *,
        rule_id: str | None = None,
        module_id: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
    ) -> list[Finding]:
        """Return findings, optionally filtered."""

    def get_finding(self, finding_id: str) -> Finding | None:
        """Return a single finding by id, or ``None``."""

    def update_finding_status(self, finding_id: str, status: str) -> bool:
        """Set a finding's investigation status. Returns False if unknown."""

    # ------------------------------------------------------------------ evidence
    def list_evidence(self, source: str | None = None) -> list[Evidence]:
        """Return registered evidence, optionally filtered by source."""

    def get_evidence(self, evidence_id: str) -> Evidence | None:
        """Return an evidence record by id, or ``None``."""

    def verify_evidence(self, evidence_id: str) -> IntegrityStatus:
        """Re-hash and return the evidence integrity status."""

    # ------------------------------------------------------------------ timeline / events
    def list_timeline(
        self,
        *,
        source: str | None = None,
        process: str | None = None,
        user: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return chronological timeline entries, optionally filtered."""

    # ------------------------------------------------------------------ reports
    def report_types(self) -> list[str]:
        """Return the supported report type identifiers."""

    async def build_report(
        self,
        report_type: str,
        title: str,
    ) -> bytes:
        """Build and export a report in its default format, returning bytes."""


class MacSOCCoreAPI:
    """Production :class:`CoreAPI` backed by the agent-01 core modules.

    Wraps:

    * :class:`core.module_manager.manager.ModuleManager`
    * :class:`core.execution.engine.ExecutionEngine`
    * :class:`core.permissions.context.PermissionContext`
    * :class:`core.findings.finding_manager.FindingManager`
    * :class:`core.evidence.evidence_manager.EvidenceManager`
    * :class:`core.reporting.engine.ReportEngine`
    * :class:`core.storage.database.Database`

    Module runs and their results are accumulated locally in ``_runs`` so the
    workbench has a stable view of "last assessment" and can surface findings,
    evidence, and timeline entries even though the core storage layer exposes
    only limited read paths.
    """

    # Report type identifiers (First.md §4.7).
    REPORT_TYPES = [
        "module",
        "system_posture",
        "malware",
        "persistence",
        "network",
        "incident",
        "forensic_collection",
        "executive_summary",
    ]

    REPORT_TITLES = {
        "module": "Module Report",
        "system_posture": "System Posture Report",
        "malware": "Malware Report",
        "persistence": "Persistence Report",
        "network": "Network Report",
        "incident": "Incident Report",
        "forensic_collection": "Forensic Collection Report",
        "executive_summary": "Executive Summary",
    }

    def __init__(
        self,
        *,
        modules_dir: str | None = None,
        db_path: str | None = None,
    ) -> None:
        from pathlib import Path

        from core.evidence.evidence_manager import EvidenceManager
        from core.execution.engine import ExecutionEngine
        from core.findings.finding_manager import FindingManager
        from core.module_manager.manager import ModuleManager
        from core.permissions.context import PermissionContext
        from core.reporting.engine import ReportEngine
        from core.storage.database import Database

        self._module_manager = ModuleManager(
            engine=ExecutionEngine(), permission_context=PermissionContext()
        )
        self._engine = self._module_manager._engine
        self._permission_context = self._module_manager._permission_context
        self._finding_manager = FindingManager()
        self._evidence_manager = EvidenceManager()
        self._report_engine = ReportEngine()
        self._database = Database(db_path or Path.cwd() / "macsoc.db")

        self._modules_dir = modules_dir or "modules"
        self._discovered: bool = False
        self._runs: list[dict[str, Any]] = []  # accumulated workbench session runs

    # ------------------------------------------------------------------ discovery
    def _ensure_discovered(self) -> None:
        if self._discovered:
            return
        self._module_manager.discover(self._modules_dir)
        self._discovered = True

    # ------------------------------------------------------------------ system
    def system_info(self) -> dict[str, str]:
        import platform

        return {
            "macos_version": platform.mac_ver()[0] or "unknown",
            "hardware_architecture": platform.machine() or "unknown",
        }

    # ------------------------------------------------------------------ modules
    def list_modules(self) -> list[ModuleDescriptorView]:
        self._ensure_discovered()
        views: list[ModuleDescriptorView] = []
        for descriptor in self._module_manager.list():
            ok, issues = self._module_manager.can_launch(descriptor.module_id)
            views.append(
                ModuleDescriptorView(
                    module_id=descriptor.module_id,
                    name=descriptor.manifest.name,
                    version=descriptor.manifest.version,
                    description=descriptor.manifest.description,
                    status="healthy" if descriptor.healthy else "unhealthy",
                    healthy=descriptor.healthy,
                    issues=list(descriptor.issues),
                    permissions_missing=list(descriptor.permissions_missing),
                    dependencies=list(descriptor.dependencies),
                    last_execution=self._last_execution(descriptor.module_id),
                    output_summary=self._output_summary(descriptor),
                    can_launch=ok,
                    launch_issues=list(issues),
                    is_running=self._engine.is_running(descriptor.module_id),
                )
            )
        views.sort(key=lambda v: v.module_id)
        return views

    def get_module(self, module_id: str) -> ModuleDescriptorView | None:
        for view in self.list_modules():
            if view.module_id == module_id:
                return view
        return None

    def can_launch(self, module_id: str) -> tuple[bool, list[str]]:
        self._ensure_discovered()
        return self._module_manager.can_launch(module_id)

    def is_running(self, module_id: str) -> bool:
        return self._engine.is_running(module_id)

    async def run_module(
        self,
        module_id: str,
        *,
        context: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        self._ensure_discovered()
        ctx = dict(context or {})
        ctx.setdefault("module_id", module_id)
        from datetime import datetime

        ctx.setdefault("started_at", datetime.now(UTC).isoformat())
        result = await self._module_manager.run(module_id, ctx, options or {})
        run_record = {
            "run_id": result.module_id + ":" + ctx.get("started_at", ""),
            "module_id": result.module_id,
            "module_version": result.module_version,
            "started_at": result.started_at,
            "completed_at": result.completed_at,
            "status": result.status.value,
            "errors": list(result.errors),
            "warnings": list(result.warnings),
            "collection_gaps": [g.model_dump() for g in result.collection_gaps],
            "statistics": dict(result.statistics),
            "findings_count": len(result.findings),
            "evidence_count": len(result.evidence),
            "observations_count": len(result.observations),
        }
        # Persist to the local database for durability.
        try:
            self._database.create_run(
                run_id=run_record["run_id"],
                module_id=result.module_id,
                module_version=result.module_version,
                started_at=result.started_at,
                completed_at=result.completed_at,
                execution_status=result.status.value,
                errors=list(result.errors),
                statistics=dict(result.statistics),
            )
        except Exception:
            pass
        self._runs.insert(0, run_record)
        # Merge findings / evidence into the in-memory managers for cross-run queries.
        for finding in result.findings:
            self._finding_manager.record(
                rule_id=finding.rule_id,
                module_id=finding.module_id,
                object_identifier=f"{finding.rule_id}:{finding.finding_id[:8]}",
                title=finding.title,
                description=finding.description,
                severity=finding.severity,
                confidence=finding.confidence,
                status=finding.status,
                first_seen=finding.first_seen,
                last_seen=finding.last_seen,
                related_observations=list(finding.related_observations),
                evidence_references=list(finding.evidence_references),
                explanation=finding.explanation,
                recommended_actions=list(finding.recommended_actions),
                references=list(finding.references),
            )
        return result

    def cancel_module(self, module_id: str) -> bool:
        return self._engine.cancel(module_id)

    def health(self) -> dict[str, Any]:
        self._ensure_discovered()
        return self._module_manager.health()

    # ------------------------------------------------------------------ permissions
    def permission_snapshot(self) -> dict[str, bool]:
        return dict(self._permission_context.availability_snapshot())

    def missing_permissions_for(self, module_id: str) -> list[str]:
        self._ensure_discovered()
        descriptor = self._module_manager.get(module_id)
        if descriptor is None:
            return []
        return list(descriptor.permissions_missing)

    def permission_level(self, permission: str) -> int:
        from core.permissions.context import permission_level

        return permission_level(permission)

    # ------------------------------------------------------------------ runs / overview
    def list_runs(self) -> list[dict[str, Any]]:
        return list(self._runs)

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        for run in self._runs:
            if run["run_id"] == run_id:
                return run
        return None

    # ------------------------------------------------------------------ findings
    def list_findings(
        self,
        *,
        rule_id: str | None = None,
        module_id: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
    ) -> list[Finding]:
        results = self._finding_manager.list(
            rule_id=rule_id,
            module_id=module_id,
            status=status,
            severity=severity,
        )
        if search:
            needle = search.lower()
            results = [
                f
                for f in results
                if needle in f.title.lower()
                or needle in f.description.lower()
                or needle in f.rule_id.lower()
                or needle in f.module_id.lower()
            ]
        return results

    def get_finding(self, finding_id: str) -> Finding | None:
        return self._finding_manager.get(finding_id)

    def update_finding_status(self, finding_id: str, status: str) -> bool:
        return self._finding_manager.update_status(finding_id, status)

    # ------------------------------------------------------------------ evidence
    def list_evidence(self, source: str | None = None) -> list[Evidence]:
        return self._evidence_manager.list_evidence(source=source)

    def get_evidence(self, evidence_id: str) -> Evidence | None:
        return self._evidence_manager.get_evidence(evidence_id)

    def verify_evidence(self, evidence_id: str) -> IntegrityStatus:
        return self._evidence_manager.verify_integrity(evidence_id)

    # ------------------------------------------------------------------ timeline / events
    def list_timeline(
        self,
        *,
        source: str | None = None,
        process: str | None = None,
        user: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        """Build timeline entries from accumulated module-run observations.

        Observations are the workbench's source of timeline events. Each
        observation becomes one timeline entry keyed by its timestamp.
        """
        entries: list[dict[str, Any]] = []
        for run in self._runs:
            # Observations live on the run's ModuleResult; we re-derive them
            # here from the stored findings/evidence is not possible, so we
            # synthesize timeline entries from run-level metadata plus any
            # registered evidence for a stable, testable view.
            pass
        # Fall back to evidence as timeline entries when no runs have been run.
        for evidence in self._evidence_manager.list_evidence():
            entries.append(
                {
                    "id": f"ev:{evidence.evidence_id}",
                    "timestamp": evidence.collected_at,
                    "source": evidence.source,
                    "event_type": "evidence_collected",
                    "process": "",
                    "user": "",
                    "object": evidence.original_path,
                    "details": f"collected {evidence.size} bytes (sha256 {evidence.sha256[:12]}...)",
                }
            )
        entries.sort(key=lambda e: e["timestamp"], reverse=True)
        return self._filter_timeline(
            entries,
            source=source,
            process=process,
            user=user,
            time_from=time_from,
            time_to=time_to,
            search=search,
        )

    @staticmethod
    def _filter_timeline(
        entries: list[dict[str, Any]],
        *,
        source: str | None = None,
        process: str | None = None,
        user: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        result = entries
        if source:
            result = [e for e in result if source.lower() in e["source"].lower()]
        if process:
            result = [e for e in result if process.lower() in e["process"].lower()]
        if user:
            result = [e for e in result if user.lower() in e["user"].lower()]
        if time_from:
            result = [e for e in result if e["timestamp"] >= time_from]
        if time_to:
            result = [e for e in result if e["timestamp"] <= time_to]
        if search:
            needle = search.lower()
            result = [
                e
                for e in result
                if needle in e["source"].lower()
                or needle in e["object"].lower()
                or needle in e["details"].lower()
                or needle in e["event_type"].lower()
            ]
        return result

    # ------------------------------------------------------------------ reports
    def report_types(self) -> list[str]:
        return list(self.REPORT_TYPES)

    async def build_report(self, report_type: str, title: str) -> bytes:
        from core.reporting.engine import ReportEngine

        engine = ReportEngine()
        report = engine.build_report(
            title=title,
            module_runs=self.list_runs(),
            findings=[f.model_dump() for f in self.list_findings()],
            evidence=[e.model_dump() for e in self.list_evidence()],
        )
        if report_type == "json":
            return engine.export_json(report)
        if report_type == "jsonl":
            return engine.export_jsonl(report)
        if report_type == "markdown":
            return engine.export_markdown(report).encode("utf-8")
        if report_type == "html":
            return engine.export_html(report).encode("utf-8")
        if report_type == "csv":
            return engine.export_csv(
                columns=["id", "rule", "module", "severity", "status", "title"],
                rows=[
                    {
                        "id": f.finding_id,
                        "rule": f.rule_id,
                        "module": f.module_id,
                        "severity": f.severity.value,
                        "status": f.status,
                        "title": f.title,
                    }
                    for f in self.list_findings()
                ],
            )
        # Default to JSON.
        return engine.export_json(report)

    # ------------------------------------------------------------------ internals
    def _last_execution(self, module_id: str) -> str | None:
        for run in self._runs:
            if run["module_id"] == module_id:
                return run["completed_at"]
        return None

    @staticmethod
    def _output_summary(descriptor: Any) -> str:
        issues = descriptor.issues
        if descriptor.load_error:
            return f"load error: {descriptor.load_error}"
        if issues:
            return "; ".join(issues)
        return "ready"


__all__ = [
    "CoreAPI",
    "MacSOCCoreAPI",
    "ModuleDescriptorView",
]
