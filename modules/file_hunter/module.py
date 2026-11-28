"""FileHunter module (First.md Module 08).

Implements the :class:`core.contracts.SecurityModule` protocol:
independent, read-only suspicious filesystem activity and integrity
investigation.

Public entry points expected by the Module Manager:
- :func:`create_module` (preferred) or module-level :data:`MODULE`.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from core.contracts import CollectionGap, Evidence, ModuleResult
from core.contracts.enums import IntegrityStatus, ModuleStatus

from .collector import FileCollector
from .detections import DetectionRunner
from .models import ScanOptions
from .normalizer import FileHunterNormalizer

MODULE_ID = "file_hunter"
MODULE_VERSION = "1.0.0"

_DEFAULT_SCAN_PATHS: list[str] = []


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


class FileHunter:
    """Suspicious filesystem activity and integrity investigation."""

    def __init__(self) -> None:
        self.module_id = MODULE_ID
        self.module_version = MODULE_VERSION

    # ------------------------------------------------------------------ protocol

    def describe(self) -> dict[str, Any]:
        """Return static module metadata (First.md §5.3)."""
        return {
            "id": self.module_id,
            "name": "FileHunter",
            "version": self.module_version,
            "description": (
                "Snapshot-based filesystem investigation: recently created or "
                "modified executables, hidden executables, suspicious paths, "
                "permissions and ownership, symlink analysis, Mach-O "
                "identification, scripts, bundle integrity, quarantine "
                "attributes, SHA-256 hashing, and baseline comparison."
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
        """Execute FileHunter and return a schema-valid :class:`ModuleResult`."""
        options = options or {}
        context = dict(context)
        context.setdefault("module_id", self.module_id)
        context.setdefault("module_version", self.module_version)
        started_at = context.get("started_at") or _utc_now()

        scan_options = self._parse_options(options)

        # ------------------------------------------------------------------ collect
        collector = FileCollector(options=scan_options)
        items = collector.collect(paths=scan_options.paths)

        # ------------------------------------------------------------------ quarantine metadata (read-only)
        quarantine_errors: list[str] = []
        if scan_options.enable_quarantine:
            for item in items:
                if item.skipped or item.oversized:
                    continue
                try:
                    await collector.inspect_quarantine(item)
                except Exception as exc:
                    quarantine_errors.append(
                        f"{item.path}: {type(exc).__name__}: {exc}"
                    )
                    item.collection_errors.append(str(exc))

        # ------------------------------------------------------------------ normalize
        normalizer = FileHunterNormalizer(self.module_id, self.module_version)
        observations, gap_notes, error_notes = normalizer.normalize_collection_result(
            items, ModuleStatus.SUCCESS, [], []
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
        for item in items:
            if not item.sha256:
                continue
            evidence.append(
                Evidence(
                    evidence_id=f"ev:{item.sha256[:16]}",
                    source="file_hunter",
                    original_path=item.path,
                    collected_path=item.path,
                    sha256=item.sha256,
                    size=item.size,
                    collected_at=_utc_now(),
                    collection_method="hash_reference",
                    tool_version=self.module_version,
                    metadata={
                        "file_type": item.file_type,
                        "is_symlink": item.is_symlink,
                        "baseline_status": item.baseline_status,
                    },
                    integrity_status=IntegrityStatus.UNVERIFIED,
                )
            )

        # ------------------------------------------------------------------ assemble result
        collection_gaps: list[CollectionGap] = []
        for item in items:
            if item.skipped and item.skip_reason:
                collection_gaps.append(
                    CollectionGap(
                        resource=item.path,
                        reason=item.skip_reason,
                        required_permission=None,
                    )
                )

        warnings: list[str] = []
        warnings.extend(quarantine_errors)
        warnings.extend(gap_notes)
        warnings.extend(error_notes)
        warnings.extend(detection_warnings)

        status = ModuleStatus.SUCCESS
        if quarantine_errors or detection_warnings or collection_gaps:
            status = ModuleStatus.PARTIAL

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
                "items_collected": len(items),
                "items_hashed": sum(1 for i in items if i.sha256),
                "findings": len(findings),
                "observations": len(observations),
            },
        )
        return result

    # ------------------------------------------------------------------ options

    def _parse_options(self, options: dict[str, Any]) -> ScanOptions:
        paths = options.get("paths") or []
        if not isinstance(paths, list):
            paths = [str(paths)]
        baseline = options.get("baseline")
        return ScanOptions(
            paths=[str(p) for p in paths],
            max_file_size=int(
                options.get("max_file_size") or ScanOptions().max_file_size
            ),
            recency_window_seconds=int(
                options.get("recency_window_seconds")
                or ScanOptions().recency_window_seconds
            ),
            suspicious_paths=options.get("suspicious_paths")
            or ScanOptions().suspicious_paths,
            enable_quarantine=bool(options.get("enable_quarantine", True)),
            baseline=baseline if isinstance(baseline, dict) else None,
        )


def create_module() -> FileHunter:
    """Factory used by the Module Manager to instantiate this module."""
    return FileHunter()


MODULE = FileHunter()
