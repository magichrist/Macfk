"""Inventory normalization to the shared Observation schema (First.md §3 Module 13, §5.2).

Raw inventory records from :class:`InventoryCollector` are normalized into
:class:`core.contracts.Observation` instances. Every observation carries the
object_type and attributes the detection engine and version matcher evaluate.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.contracts import Observation


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _new_id() -> str:
    return uuid4().hex


class InventoryNormalizer:
    """Normalize raw inventory records into schema-conformant observations."""

    def __init__(
        self, module_id: str = "vuln_hunter", source: str = "vuln_hunter_inventory"
    ):
        self.module_id = module_id
        self.source = source

    # ------------------------------------------------------------------ entry point

    def normalize_all(
        self,
        raw: dict[str, list[dict[str, Any]]],
        timestamp: str | None = None,
    ) -> list[Observation]:
        """Normalize every inventory bucket into observations."""
        ts = timestamp or _utc_now()
        observations: list[Observation] = []
        for record in raw.get("applications", []):
            observations.append(self.normalize_application(record, ts))
        for record in raw.get("browsers", []):
            observations.append(self.normalize_browser(record, ts))
        for record in raw.get("packages", []):
            observations.append(self.normalize_package(record, ts))
        for record in raw.get("homebrew", []):
            observations.append(self.normalize_homebrew(record, ts))
        for record in raw.get("dev_dependencies", []):
            observations.append(self.normalize_dev_dependency(record, ts))
        for record in raw.get("libraries", []):
            observations.append(self.normalize_library(record, ts))
        return observations

    # ------------------------------------------------------------------ per-type normalizers

    def normalize_application(
        self, record: dict[str, Any], timestamp: str | None = None
    ) -> Observation:
        ts = timestamp or _utc_now()
        attributes = {
            "name": record.get("name", ""),
            "version": record.get("version", "unknown"),
            "vendor": record.get("vendor", "unknown"),
            "bundle_id": record.get("bundle_id", ""),
            "path": record.get("path", ""),
            "source": record.get("source", "applications"),
            "supported": bool(record.get("supported", True)),
            "latest_version": record.get("latest_version", ""),
            "outdated": bool(record.get("outdated", False)),
        }
        return Observation(
            observation_id=_new_id(),
            module_id=self.module_id,
            source=self.source,
            timestamp=ts,
            object_type="application",
            object_identifier=record.get("bundle_id")
            or record.get("name")
            or "unknown",
            attributes=attributes,
        )

    def normalize_browser(
        self, record: dict[str, Any], timestamp: str | None = None
    ) -> Observation:
        ts = timestamp or _utc_now()
        attributes = {
            "name": record.get("name", ""),
            "version": record.get("version", "unknown"),
            "vendor": record.get("vendor", "unknown"),
            "path": record.get("path", ""),
            "source": record.get("source", "browser_inventory"),
            "extensions": list(record.get("extensions", [])),
        }
        return Observation(
            observation_id=_new_id(),
            module_id=self.module_id,
            source=self.source,
            timestamp=ts,
            object_type="browser",
            object_identifier=record.get("path") or record.get("name") or "unknown",
            attributes=attributes,
        )

    def normalize_package(
        self, record: dict[str, Any], timestamp: str | None = None
    ) -> Observation:
        ts = timestamp or _utc_now()
        attributes = {
            "name": record.get("name", ""),
            "version": record.get("version", "unknown"),
            "manager": record.get("manager", "unknown"),
            "source": record.get("source", "package_manager"),
        }
        return Observation(
            observation_id=_new_id(),
            module_id=self.module_id,
            source=self.source,
            timestamp=ts,
            object_type="package",
            object_identifier=f"{record.get('manager', 'unknown')}:{record.get('name', 'unknown')}",
            attributes=attributes,
        )

    def normalize_homebrew(
        self, record: dict[str, Any], timestamp: str | None = None
    ) -> Observation:
        ts = timestamp or _utc_now()
        attributes = {
            "name": record.get("name", ""),
            "version": record.get("version", "unknown"),
            "tap": record.get("tap", ""),
            "installed_as_dependency": bool(
                record.get("installed_as_dependency", False)
            ),
            "source": record.get("source", "homebrew"),
        }
        return Observation(
            observation_id=_new_id(),
            module_id=self.module_id,
            source=self.source,
            timestamp=ts,
            object_type="homebrew_formula",
            object_identifier=record.get("name") or "unknown",
            attributes=attributes,
        )

    def normalize_dev_dependency(
        self, record: dict[str, Any], timestamp: str | None = None
    ) -> Observation:
        ts = timestamp or _utc_now()
        attributes = {
            "name": record.get("name", ""),
            "version": record.get("version", "unknown"),
            "ecosystem": record.get("ecosystem", "unknown"),
            "manifest": record.get("manifest", ""),
            "source": record.get("source", "dev_dependency_inventory"),
        }
        return Observation(
            observation_id=_new_id(),
            module_id=self.module_id,
            source=self.source,
            timestamp=ts,
            object_type="dev_dependency",
            object_identifier=f"{record.get('ecosystem', 'unknown')}:{record.get('name', 'unknown')}",
            attributes=attributes,
        )

    def normalize_library(
        self, record: dict[str, Any], timestamp: str | None = None
    ) -> Observation:
        ts = timestamp or _utc_now()
        attributes = {
            "name": record.get("name", ""),
            "version": record.get("version", "unknown"),
            "vendor": record.get("vendor", "unknown"),
            "path": record.get("path", ""),
            "vulnerable": bool(record.get("vulnerable", False)),
            "cve_ids": list(record.get("cve_ids", [])),
            "source": record.get("source", "library_inventory"),
        }
        return Observation(
            observation_id=_new_id(),
            module_id=self.module_id,
            source=self.source,
            timestamp=ts,
            object_type="library",
            object_identifier=record.get("path")
            or f"{record.get('name', 'unknown')}@{record.get('version', 'unknown')}",
            attributes=attributes,
        )
