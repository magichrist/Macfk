"""FileHunter observation normalizer.

Converts :class:`modules.file_hunter.models.FileItem` objects into shared
:class:`core.contracts.Observation` instances. Timestamps are UTC.
"""

from __future__ import annotations

from typing import Any

from core.contracts import Observation
from core.contracts.enums import ModuleStatus
from core.normalization.pipeline import NormalizationPipeline

from .models import FileItem


class FileHunterNormalizer:
    """Normalize file items into shared observations."""

    def __init__(self, module_id: str, module_version: str):
        self._module_id = module_id
        self._module_version = module_version
        self._pipeline = NormalizationPipeline()

    def normalize_item(self, item: FileItem) -> Observation:
        """Turn one file item into an observation.

        Collected facts live in ``attributes`` so the detection engine can
        match on them (file type, permissions, baseline status, ...).
        """
        attributes: dict[str, Any] = {
            "module_version": self._module_version,
            "size": item.size,
            "sha256": item.sha256,
            "file_type": item.file_type,
            "is_symlink": item.is_symlink,
            "symlink_target": item.symlink_target,
            "hidden": item.hidden,
            "suspicious_path": item.suspicious_path,
            "recently_created": item.recently_created,
            "recently_modified": item.recently_modified,
            "created_at": item.created_at,
            "modified_at": item.modified_at,
            "mode": item.mode,
            "uid": item.uid,
            "gid": item.gid,
            "owner": item.owner,
            "group": item.group,
            "permission_issues": item.permission_issues,
            "is_bundle": item.is_bundle,
            "bundle_identifier": item.bundle_identifier,
            "bundle_executable": item.bundle_executable,
            "bundle_issues": item.bundle_issues,
            "embedded_script": item.embedded_script,
            "quarantine": item.quarantine,
            "quarantine_agent": item.quarantine_agent,
            "quarantine_origin": item.quarantine_origin,
            "oversized": item.oversized,
            "skipped": item.skipped,
            "skip_reason": item.skip_reason,
            "collection_errors": item.collection_errors,
            "baseline_status": item.baseline_status,
        }
        if item.macho is not None:
            attributes["macho"] = item.macho

        return self._pipeline.normalize_observation(
            module_id=self._module_id,
            source="file_hunter",
            object_type=item.object_type,
            object_identifier=item.path,
            attributes=attributes,
            evidence_reference=f"file_hunter:file:{item.sha256 or item.path}",
        )

    def normalize_collection_result(
        self,
        items: list[FileItem],
        status: ModuleStatus,
        gaps: list[str],
        errors: list[str],
    ) -> tuple[list[Observation], list[str], list[str]]:
        observations = [self.normalize_item(item) for item in items]
        return observations, list(gaps), list(errors)
