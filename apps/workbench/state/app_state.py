"""Shared workbench application state.

Holds the :class:`CoreAPI` handle, the accumulated module-run history, and the
UI's transient state (current view, active filters, selection, in-flight run
progress). Screens read from and write to this object via ``self.app.state``,
which keeps the business logic separable from the Textual widget tree and easy
to test with synthetic view models.

The :class:`InvestigationContext` (``self.investigation``) is the canonical
place for the currently selected entity and its related entities; it persists
as the analyst navigates between the six workbench areas. The legacy per-screen
selection fields (``selected_finding_id``, ``selected_evidence_id``,
``selected_module_id``) are retained for backwards compatibility but are
superseded by the investigation context.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.contracts.enums import Severity

from ..api.protocol import CoreAPI, ModuleDescriptorView
from .investigation import InvestigationContext, add_breadcrumb, clear_context

# Severities treated as "high priority" for the overview screen.
HIGH_PRIORITY_SEVERITIES = {Severity.HIGH.value, Severity.CRITICAL.value}


@dataclass
class RunProgress:
    """Progress for a single in-flight module run."""

    module_id: str
    percent: float = 0.0
    message: str = ""
    done: bool = False
    status: str = "running"


@dataclass
class AppState:
    """Mutable UI state plus the core API handle.

    ``core`` is injected at construction; production passes a
    :class:`MacSOCCoreAPI`, tests pass a fake :class:`CoreAPI`.
    """

    core: CoreAPI

    # ------------------------------------------------------------------ navigation
    current_view: str = "overview"

    # ------------------------------------------------------------------ investigation context (the heart of the workbench)
    investigation: InvestigationContext = field(default_factory=InvestigationContext)

    # ------------------------------------------------------------------ run history
    runs: list[dict[str, Any]] = field(default_factory=list)

    # ------------------------------------------------------------------ filters (shared by list screens)
    search: str = ""
    sort_field: str = ""
    sort_reverse: bool = False
    status_filter: str | None = None
    severity_filter: str | None = None
    module_filter: str | None = None
    source_filter: str | None = None
    process_filter: str | None = None
    user_filter: str | None = None
    time_from: str | None = None
    time_to: str | None = None

    # ------------------------------------------------------------------ selection
    # Kept for backwards compatibility; superseded by ``investigation``.
    selected_finding_id: str | None = None
    selected_evidence_id: str | None = None
    selected_module_id: str | None = None

    # ------------------------------------------------------------------ execution
    run_progress: dict[str, RunProgress] = field(default_factory=dict)
    launch_busy: bool = False
    launch_error: str | None = None

    # ------------------------------------------------------------------ derived helpers
    def modules(self) -> list[ModuleDescriptorView]:
        return self.core.list_modules()

    def runs_list(self) -> list[dict[str, Any]]:
        return list(self.runs) if self.runs else self.core.list_runs()

    def findings(self) -> list[Any]:
        return self.core.list_findings(
            rule_id=None,
            module_id=self.module_filter,
            status=self.status_filter,
            severity=self.severity_filter,
            search=self.search or None,
        )

    def evidence_list(self) -> list[Any]:
        return self.core.list_evidence(source=self.source_filter or None)

    def timeline(self) -> list[dict[str, Any]]:
        return self.core.list_timeline(
            source=self.source_filter,
            process=self.process_filter,
            user=self.user_filter,
            time_from=self.time_from,
            time_to=self.time_to,
            search=self.search or None,
        )

    def high_priority_findings(self) -> list[Any]:
        all_findings = self.core.list_findings()
        return [
            f
            for f in all_findings
            if getattr(f.severity, "value", f.severity) in HIGH_PRIORITY_SEVERITIES
        ]

    def modules_requiring_permissions(self) -> list[ModuleDescriptorView]:
        return [m for m in self.modules() if m.permissions_missing]

    def healthy_module_count(self) -> int:
        return sum(1 for m in self.modules() if m.healthy)

    def total_module_count(self) -> int:
        return len(self.modules())

    def open_findings_count(self) -> int:
        """Count of findings not yet resolved/suppressed/false positive."""
        closed = {"resolved", "suppressed", "false_positive"}
        return sum(
            1
            for f in self.core.list_findings()
            if getattr(f, "status", "new") not in closed
        )

    # ------------------------------------------------------------------ investigation context API
    def set_investigation(
        self,
        *,
        entity_type: str,
        entity_id: str,
        entity_name: str | None = None,
        entity_data: dict | None = None,
        breadcrumb: list | None = None,
    ) -> InvestigationContext:
        """Select an entity as the subject of the current investigation."""
        from .investigation import set_context

        return set_context(
            self.investigation,
            entity_type=entity_type,
            entity_id=entity_id,
            entity_name=entity_name,
            entity_data=entity_data,
            breadcrumb=breadcrumb,
        )

    def clear_investigation(self) -> None:
        """Clear the investigation context and any breadcrumb."""
        clear_context(self.investigation)
        self.selected_finding_id = None
        self.selected_evidence_id = None
        self.selected_module_id = None

    def add_breadcrumb(self, entry: dict[str, Any]) -> None:
        """Append an entity step to the investigation breadcrumb path."""
        add_breadcrumb(self.investigation, entry)

    def push_entity(self, entry: dict[str, Any]) -> None:
        """Push the current entity onto the breadcrumb and select a new one."""
        from .investigation import push_entity

        push_entity(self.investigation, entry)

    def pop_entity(self) -> bool:
        """Pop the last breadcrumb step and re-select it as the active entity."""
        from .investigation import pop_entity

        return pop_entity(self.investigation)

    # ------------------------------------------------------------------ filters
    def clear_filters(self) -> None:
        self.search = ""
        self.sort_field = ""
        self.sort_reverse = False
        self.status_filter = None
        self.severity_filter = None
        self.module_filter = None
        self.source_filter = None
        self.process_filter = None
        self.user_filter = None
        self.time_from = None
        self.time_to = None

    def set_launch_busy(self, busy: bool, error: str | None = None) -> None:
        self.launch_busy = busy
        self.launch_error = error

    def set_progress(
        self, module_id: str, percent: float, message: str, done: bool = False
    ) -> None:
        self.run_progress[module_id] = RunProgress(
            module_id=module_id,
            percent=percent,
            message=message,
            done=done,
            status="done" if done else "running",
        )

    def clear_progress(self, module_id: str) -> None:
        self.run_progress.pop(module_id, None)

    def is_running(self, module_id: str) -> bool:
        return self.core.is_running(module_id) or module_id in self.run_progress

    def snapshot_for_testing(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot (test helper, not production use)."""
        investigation = self.investigation
        return {
            "current_view": self.current_view,
            "search": self.search,
            "run_count": len(self.runs_list()),
            "module_count": self.total_module_count(),
            "healthy_module_count": self.healthy_module_count(),
            "finding_count": len(self.findings()),
            "evidence_count": len(self.evidence_list()),
            "timeline_count": len(self.timeline()),
            "open_findings_count": self.open_findings_count(),
            "launch_busy": self.launch_busy,
            "launch_error": self.launch_error,
            "investigation_active": investigation.active,
            "investigation_entity_type": investigation.entity_type,
            "investigation_entity_id": investigation.entity_id,
            "breadcrumb_length": len(investigation.breadcrumb),
            **{
                f"related_{key}": count
                for key, count in {
                    "files": len(investigation.related_files),
                    "network": len(investigation.related_network),
                    "persistence": len(investigation.related_persistence),
                    "users": len(investigation.related_users),
                    "events": len(investigation.related_events),
                    "findings": len(investigation.related_findings),
                    "evidence": len(investigation.evidence_references),
                }.items()
            },
        }


__all__ = [
    "HIGH_PRIORITY_SEVERITIES",
    "AppState",
    "InvestigationContext",
    "RunProgress",
]
