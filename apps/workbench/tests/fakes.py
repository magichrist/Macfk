"""Synthetic test doubles for the workbench UI.

Implements the :class:`apps.workbench.api.protocol.CoreAPI` protocol with
deterministic, in-memory data so the UI is tested without the live system, the
filesystem, or any module collector logic. These fakes live only inside the
workbench test directory.
"""

from __future__ import annotations

from typing import Any

from core.contracts import Evidence, Finding, ModuleResult
from core.contracts.enums import Confidence, IntegrityStatus, ModuleStatus, Severity

from ..api.protocol import ModuleDescriptorView

_FIXED_NOW = "2026-11-27T12:00:00+00:00"


def _finding(
    finding_id: str = "f1",
    rule_id: str = "rule_suspicious_process",
    module_id: str = "proc_hunter",
    title: str = "Suspicious process detected",
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.HIGH,
    status: str = "new",
) -> Finding:
    return Finding(
        finding_id=finding_id,
        rule_id=rule_id,
        module_id=module_id,
        title=title,
        description="A process was launched from an unusual location.",
        severity=severity,
        confidence=confidence,
        status=status,
        first_seen="2026-11-27T10:00:00+00:00",
        last_seen="2026-11-27T10:05:00+00:00",
        related_observations=["obs-1"],
        evidence_references=["e1"],
        explanation="The process binary is unsigned and launched from /tmp.",
        recommended_actions=["Inspect the process parent", "Quarantine the binary"],
        references=["https://example.com/rule"],
    )


def _evidence(
    evidence_id: str = "e1",
    source: str = "proc_hunter",
    integrity: IntegrityStatus = IntegrityStatus.VERIFIED,
) -> Evidence:
    return Evidence(
        evidence_id=evidence_id,
        source=source,
        original_path="/private/var/log/sample.log",
        collected_path=f"/evidence_store/{evidence_id}/{evidence_id}_sample.log",
        sha256="a" * 64,
        size=1024,
        collected_at="2026-11-27T10:00:00+00:00",
        collection_method="copy",
        tool_version="1.0.0",
        metadata={},
        integrity_status=integrity,
    )


def _module_view(
    module_id: str = "mod_a",
    *,
    healthy: bool = True,
    permissions_missing: list[str] | None = None,
    running: bool = False,
    issues: list[str] | None = None,
) -> ModuleDescriptorView:
    return ModuleDescriptorView(
        module_id=module_id,
        name=f"{module_id.replace('_', ' ').title()} Module",
        version="1.0.0",
        description=f"Description for {module_id}",
        status="healthy" if healthy else "unhealthy",
        healthy=healthy,
        issues=list(issues or []),
        permissions_missing=list(permissions_missing or []),
        dependencies=[],
        last_execution="2026-11-27T11:00:00+00:00" if not running else None,
        output_summary="ready" if healthy else "preflight failed",
        can_launch=healthy and not permissions_missing,
        launch_issues=list(issues or []),
        is_running=running,
    )


class FakeCoreAPI:
    """Deterministic fake implementing CoreAPI for UI tests."""

    def __init__(self) -> None:
        self.modules = {
            "mod_a": _module_view("mod_a", healthy=True),
            "mod_b": _module_view(
                "mod_b",
                healthy=False,
                permissions_missing=["full_disk_access"],
                issues=["missing dependency: foo"],
            ),
            "mod_c": _module_view("mod_c", healthy=True, running=True),
        }
        self.findings = [
            _finding("f1"),
            _finding(
                "f2",
                severity=Severity.CRITICAL,
                module_id="mod_b",
                title="Critical kernel extension loaded",
                rule_id="rule_kernel_extension",
            ),
            _finding(
                "f3",
                severity=Severity.LOW,
                status="resolved",
                title="Low severity configuration drift",
                rule_id="rule_config_drift",
            ),
        ]
        self.evidence = [
            _evidence("e1"),
            _evidence("e2", integrity=IntegrityStatus.TAMPERED),
        ]
        self.runs = [
            {
                "run_id": "mod_a:2026-11-27T11:00:00+00:00",
                "module_id": "mod_a",
                "module_version": "1.0.0",
                "started_at": "2026-11-27T11:00:00+00:00",
                "completed_at": "2026-11-27T11:05:00+00:00",
                "status": "SUCCESS",
                "errors": [],
                "findings_count": 1,
                "evidence_count": 1,
            }
        ]
        self.captured_runs: list[dict[str, Any]] = []
        self.verify_calls: list[str] = []
        self.build_report_calls: list[tuple[str, str]] = []
        self.launch_calls: list[str] = []
        self.cancel_calls: list[str] = []
        self.run_module_result = ModuleResult(
            module_id="mod_a",
            module_version="1.0.0",
            started_at=_FIXED_NOW,
            completed_at=_FIXED_NOW,
            status=ModuleStatus.SUCCESS,
            findings=[_finding()],
            evidence=[_evidence()],
        )

    # ------------------------------------------------------------------ system
    def system_info(self) -> dict[str, str]:
        return {"macos_version": "14.5", "hardware_architecture": "arm64"}

    # ------------------------------------------------------------------ modules
    def list_modules(self) -> list[ModuleDescriptorView]:
        return list(self.modules.values())

    def get_module(self, module_id: str) -> ModuleDescriptorView | None:
        return self.modules.get(module_id)

    def can_launch(self, module_id: str) -> tuple[bool, list[str]]:
        mod = self.modules.get(module_id)
        if mod is None:
            return (False, ["unknown module"])
        return (mod.can_launch, list(mod.launch_issues))

    def is_running(self, module_id: str) -> bool:
        mod = self.modules.get(module_id)
        return bool(mod and mod.is_running)

    async def run_module(
        self,
        module_id: str,
        *,
        context: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
    ) -> ModuleResult:
        self.launch_calls.append(module_id)
        self.captured_runs.append(
            {"module_id": module_id, "context": context or {}, "options": options or {}}
        )
        return self.run_module_result

    def cancel_module(self, module_id: str) -> bool:
        self.cancel_calls.append(module_id)
        return True

    def health(self) -> dict[str, Any]:
        return {"modules": 3, "healthy": 2, "unhealthy": 1, "ids": sorted(self.modules)}

    # ------------------------------------------------------------------ permissions
    def permission_snapshot(self) -> dict[str, bool]:
        return {"root": False, "full_disk_access": False, "tcc:contacts": False}

    def missing_permissions_for(self, module_id: str) -> list[str]:
        mod = self.modules.get(module_id)
        return list(mod.permissions_missing) if mod else []

    def permission_level(self, permission: str) -> int:
        p = permission.lower()
        if p == "root":
            return 1
        if p == "full_disk_access" or p.startswith("tcc:"):
            return 2
        if p.startswith("entitlement:"):
            return 3
        return 0

    # ------------------------------------------------------------------ runs / overview
    def list_runs(self) -> list[dict[str, Any]]:
        return list(self.runs)

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        for run in self.runs:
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
        result = list(self.findings)
        if module_id:
            result = [f for f in result if f.module_id == module_id]
        if status:
            result = [f for f in result if f.status == status]
        if severity:
            result = [
                f
                for f in result
                if str(getattr(f.severity, "value", f.severity)) == severity
            ]
        if search:
            needle = search.lower()
            result = [
                f
                for f in result
                if needle in f.title.lower() or needle in f.rule_id.lower()
            ]
        return result

    def get_finding(self, finding_id: str) -> Finding | None:
        for f in self.findings:
            if f.finding_id == finding_id:
                return f
        return None

    def update_finding_status(self, finding_id: str, status: str) -> bool:
        return True

    # ------------------------------------------------------------------ evidence
    def list_evidence(self, source: str | None = None) -> list[Evidence]:
        result = list(self.evidence)
        if source:
            result = [e for e in result if e.source == source]
        return result

    def get_evidence(self, evidence_id: str) -> Evidence | None:
        for e in self.evidence:
            if e.evidence_id == evidence_id:
                return e
        return None

    def verify_evidence(self, evidence_id: str) -> IntegrityStatus:
        self.verify_calls.append(evidence_id)
        return IntegrityStatus.VERIFIED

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
        entries = [
            {
                "id": "t1",
                "timestamp": "2026-11-27T10:00:00+00:00",
                "source": "proc_hunter",
                "event_type": "process_start",
                "process": "/usr/sbin/syslogd",
                "user": "root",
                "object": "syslogd",
                "details": "process started",
            },
            {
                "id": "t2",
                "timestamp": "2026-11-27T10:05:00+00:00",
                "source": "net_hunter",
                "event_type": "network_connection",
                "process": "/usr/sbin/mDNSResponder",
                "user": "_mdnsresponder",
                "object": "224.0.0.251:5353",
                "details": "outbound UDP",
            },
        ]
        if source:
            entries = [e for e in entries if source in e["source"]]
        if process:
            entries = [e for e in entries if process in e["process"]]
        if user:
            entries = [e for e in entries if user in e["user"]]
        if time_from:
            entries = [e for e in entries if e["timestamp"] >= time_from]
        if time_to:
            entries = [e for e in entries if e["timestamp"] <= time_to]
        if search:
            needle = search.lower()
            entries = [
                e
                for e in entries
                if needle in e["source"].lower() or needle in e["details"].lower()
            ]
        return entries

    # ------------------------------------------------------------------ reports
    def report_types(self) -> list[str]:
        return [
            "module",
            "system_posture",
            "malware",
            "persistence",
            "network",
            "incident",
            "forensic_collection",
            "executive_summary",
        ]

    async def build_report(self, report_type: str, title: str) -> bytes:
        self.build_report_calls.append((report_type, title))
        return b'{"report": true}'


__all__ = ["FakeCoreAPI", "_evidence", "_finding", "_module_view"]
