"""BrowserHunter module (First.md Module 16).

Implements the :class:`core.contracts.SecurityModule` protocol:
independent, read-only browser security surface-area investigation.

Public entry points expected by the Module Manager:
- :func:`create_module` (preferred) or module-level :data:`MODULE`.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from core.contracts import CollectionGap, Evidence, ModuleResult
from core.contracts.enums import IntegrityStatus, ModuleStatus

from .collector import BrowserCollector
from .detections import DetectionRunner
from .models import ScanOptions
from .normalizer import BrowserHunterNormalizer

MODULE_ID = "browser_hunter"
MODULE_VERSION = "1.0.0"


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


class BrowserHunter:
    """Browser security and browser-related compromise investigation."""

    def __init__(self) -> None:
        self.module_id = MODULE_ID
        self.module_version = MODULE_VERSION

    # ------------------------------------------------------------------ protocol

    def describe(self) -> dict[str, Any]:
        """Return static module metadata (First.md §5.3)."""
        return {
            "id": self.module_id,
            "name": "BrowserHunter",
            "version": self.module_version,
            "description": (
                "Browser security surface-area investigation: browser "
                "enumeration and versions, extensions (IDs, permissions), "
                "native messaging hosts, managed policies, download/quarantine "
                "metadata, browser-related persistence, and (opt-in forensic "
                "profile only) sensitive database metadata. History, cookies, "
                "and authentication databases are never collected by default."
            ),
            "platform": {"os": "macos", "architectures": ["arm64", "x86_64"]},
            "execution": {"mode": "snapshot", "read_only": True, "timeout": 300},
            "permissions": {
                "root": "optional",
                "full_disk_access": "optional",
                "notes": (
                    "Root and Full Disk Access are optional. Without them, "
                    "protected paths are reported as collection gaps and the "
                    "module reports PARTIAL rather than failing."
                ),
            },
            "dependencies": [],
            "outputs": ["observation", "finding", "evidence_reference"],
            "integrations": [],
            "read_only": True,
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any] | None = None
    ) -> ModuleResult:
        """Execute BrowserHunter and return a schema-valid :class:`ModuleResult`."""
        options = options or {}
        context = dict(context)
        context.setdefault("module_id", self.module_id)
        context.setdefault("module_version", self.module_version)
        started_at = context.get("started_at") or _utc_now()

        scan_options = self._parse_options(options)
        collector = BrowserCollector(options=scan_options)

        # ------------------------------------------------------------------ collect
        browsers = collector.enumerate_browsers(paths=scan_options.paths)

        extensions: list = []
        hosts: list = []
        policies: list = []
        for browser in browsers:
            extensions.extend(collector.enumerate_extensions(browser))
            hosts.extend(collector.enumerate_native_messaging_hosts(browser))
            policies.extend(collector.collect_policies(browser))
        persistence = collector.collect_browser_persistence(browsers)
        downloads = await collector.collect_downloads()
        sensitive_dbs = collector.collect_sensitive_db_metadata(browsers)

        # ------------------------------------------------------------------ normalize
        normalizer = BrowserHunterNormalizer(self.module_id, self.module_version)
        observations, gap_notes, error_notes = normalizer.normalize_collection_result(
            browsers,
            extensions,
            hosts,
            policies,
            persistence,
            downloads,
            sensitive_dbs,
            ModuleStatus.SUCCESS,
            [],
            [],
        )

        # ------------------------------------------------------------------ detect
        detection_runner = DetectionRunner(strict=False)
        findings: list = []
        detection_warnings: list[str] = list(detection_runner.rejected_rules)
        if detection_runner.load_error:
            detection_warnings.append(detection_runner.load_error)
        try:
            findings, rule_warnings = detection_runner.run(observations)
            detection_warnings.extend(rule_warnings)
        except Exception as exc:
            detection_warnings.append(
                f"detection engine failed: {type(exc).__name__}: {exc}"
            )

        # ------------------------------------------------------------------ evidence (read-only references, never copied)
        evidence: list[Evidence] = []
        for item in downloads:
            if not item.sha256:
                continue
            evidence.append(
                Evidence(
                    evidence_id=f"ev:{item.sha256[:16]}",
                    source="browser_hunter",
                    original_path=item.path,
                    collected_path=item.path,
                    sha256=item.sha256,
                    size=item.size,
                    collected_at=_utc_now(),
                    collection_method="hash_reference",
                    tool_version=self.module_version,
                    metadata={
                        "quarantine_agent": item.quarantine_agent,
                        "quarantine_origin": item.quarantine_origin,
                    },
                    integrity_status=IntegrityStatus.UNVERIFIED,
                )
            )

        # ------------------------------------------------------------------ assemble result
        warnings: list[str] = []
        warnings.extend(gap_notes)
        warnings.extend(error_notes)
        warnings.extend(detection_warnings)

        status = ModuleStatus.SUCCESS
        if warnings:
            status = ModuleStatus.PARTIAL

        collection_gaps: list[CollectionGap] = []
        # BrowserHunter degrades gracefully; missing directories are not errors.

        completed_at = _utc_now()
        result = ModuleResult(
            module_id=self.module_id,
            module_version=self.module_version,
            started_at=started_at,
            completed_at=completed_at,
            status=status,
            observations=observations,
            findings=list(findings),
            evidence=evidence,
            warnings=warnings,
            errors=error_notes,
            collection_gaps=collection_gaps,
            statistics={
                "browsers": len(browsers),
                "extensions": len(extensions),
                "native_messaging_hosts": len(hosts),
                "policies": len(policies),
                "persistence_items": len(persistence),
                "downloads": len(downloads),
                "sensitive_dbs": len(sensitive_dbs),
                "findings": len(findings),
                "observations": len(observations),
            },
        )
        return result

    # ------------------------------------------------------------------ options

    def _parse_options(self, options: dict[str, Any]) -> ScanOptions:
        return ScanOptions(
            paths=options.get("paths") or [],
            scope=list(options.get("scope") or ScanOptions().scope),
            include_forensic_profile=bool(
                options.get("include_forensic_profile", False)
            ),
            max_file_size=int(
                options.get("max_file_size") or ScanOptions().max_file_size
            ),
            applications_dirs=options.get("applications_dirs")
            or ScanOptions().applications_dirs,
            home_dir=options.get("home_dir"),
        )


def create_module() -> BrowserHunter:
    """Factory used by the Module Manager to instantiate this module."""
    return BrowserHunter()


MODULE = BrowserHunter()
