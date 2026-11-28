"""BrowserHunter observation normalizer.

Converts BrowserHunter collector models into shared
:class:`core.contracts.Observation` instances. Timestamps are UTC.
"""

from __future__ import annotations

from typing import Any

from core.contracts import Observation
from core.contracts.enums import ModuleStatus
from core.normalization.pipeline import NormalizationPipeline

from .models import (
    BrowserInfo,
    BrowserPersistenceItem,
    BrowserPolicy,
    DownloadQuarantineItem,
    ExtensionInfo,
    NativeMessagingHost,
    SensitiveDbInfo,
)


def _attributes(
    base: dict[str, Any], extra: dict[str, Any] | None = None
) -> dict[str, Any]:
    attributes: dict[str, Any] = dict(base)
    if extra:
        attributes.update(extra)
    return attributes


class BrowserHunterNormalizer:
    """Normalize browser hunter collector output into shared observations."""

    def __init__(self, module_id: str, module_version: str):
        self._module_id = module_id
        self._module_version = module_version
        self._pipeline = NormalizationPipeline()

    # ------------------------------------------------------------------ browsers

    def browser_observation(self, browser: BrowserInfo) -> Observation:
        return self._pipeline.normalize_observation(
            module_id=self._module_id,
            source="browser_hunter",
            object_type="browser",
            object_identifier=browser.path,
            attributes=_attributes(
                {
                    "module_version": self._module_version,
                    "bundle_identifier": browser.bundle_identifier,
                    "bundle_name": browser.bundle_name,
                    "version": browser.version,
                    "executable_path": browser.executable_path,
                    "category": browser.category,
                }
            ),
            evidence_reference=f"browser_hunter:browser:{browser.path}",
        )

    # ------------------------------------------------------------------ extensions

    def extension_observation(self, extension: ExtensionInfo) -> Observation:
        return self._pipeline.normalize_observation(
            module_id=self._module_id,
            source="browser_hunter",
            object_type="browser_extension",
            object_identifier=extension.extension_id or extension.path,
            attributes=_attributes(
                {
                    "module_version": self._module_version,
                    "browser": extension.browser,
                    "extension_id": extension.extension_id,
                    "name": extension.name,
                    "version": extension.version,
                    "permissions": extension.permissions,
                    "path": extension.path,
                    "update_url": extension.update_url,
                }
            ),
            evidence_reference=f"browser_hunter:extension:{extension.path}",
        )

    # ------------------------------------------------------------------ native messaging hosts

    def native_messaging_host_observation(
        self, host: NativeMessagingHost
    ) -> Observation:
        return self._pipeline.normalize_observation(
            module_id=self._module_id,
            source="browser_hunter",
            object_type="native_messaging_host",
            object_identifier=host.path,
            attributes=_attributes(
                {
                    "module_version": self._module_version,
                    "browser": host.browser,
                    "name": host.name,
                    "path": host.path,
                    "allowed_origins": host.allowed_origins,
                }
            ),
            evidence_reference=f"browser_hunter:native_messaging_host:{host.path}",
        )

    # ------------------------------------------------------------------ policies

    def policy_observation(self, policy: BrowserPolicy) -> Observation:
        return self._pipeline.normalize_observation(
            module_id=self._module_id,
            source="browser_hunter",
            object_type="browser_policy",
            object_identifier=f"{policy.source}:{policy.policy_id}",
            attributes=_attributes(
                {
                    "module_version": self._module_version,
                    "policy_id": policy.policy_id,
                    "source": policy.source,
                    "value": policy.value,
                    "value_type": policy.value_type,
                }
            ),
            evidence_reference=f"browser_hunter:policy:{policy.source}",
        )

    # ------------------------------------------------------------------ persistence

    def persistence_observation(self, item: BrowserPersistenceItem) -> Observation:
        return self._pipeline.normalize_observation(
            module_id=self._module_id,
            source="browser_hunter",
            object_type="browser_persistence",
            object_identifier=item.plist_path,
            attributes=_attributes(
                {
                    "module_version": self._module_version,
                    "plist_path": item.plist_path,
                    "label": item.label,
                    "program": item.program,
                    "references_browser": item.references_browser,
                }
            ),
            evidence_reference=f"browser_hunter:persistence:{item.plist_path}",
        )

    # ------------------------------------------------------------------ downloads

    def download_observation(self, item: DownloadQuarantineItem) -> Observation:
        return self._pipeline.normalize_observation(
            module_id=self._module_id,
            source="browser_hunter",
            object_type="download",
            object_identifier=item.path,
            attributes=_attributes(
                {
                    "module_version": self._module_version,
                    "path": item.path,
                    "size": item.size,
                    "sha256": item.sha256,
                    "quarantine_agent": item.quarantine_agent,
                    "quarantine_origin": item.quarantine_origin,
                }
            ),
            evidence_reference=f"browser_hunter:download:{item.path}",
        )

    # ------------------------------------------------------------------ sensitive databases (forensic profile only)

    def sensitive_db_observation(self, item: SensitiveDbInfo) -> Observation:
        return self._pipeline.normalize_observation(
            module_id=self._module_id,
            source="browser_hunter",
            object_type="browser_sensitive_db",
            object_identifier=item.path,
            attributes=_attributes(
                {
                    "module_version": self._module_version,
                    "path": item.path,
                    "kind": item.kind,
                    "size": item.size,
                    "modified_at": item.modified_at,
                    "contents_read": item.contents_read,
                }
            ),
            evidence_reference=f"browser_hunter:sensitive_db:{item.path}",
        )

    # ------------------------------------------------------------------ collection result

    def normalize_collection_result(
        self,
        browsers: list[BrowserInfo],
        extensions: list[ExtensionInfo],
        hosts: list[NativeMessagingHost],
        policies: list[BrowserPolicy],
        persistence: list[BrowserPersistenceItem],
        downloads: list[DownloadQuarantineItem],
        sensitive_dbs: list[SensitiveDbInfo],
        status: ModuleStatus,
        gaps: list[str],
        errors: list[str],
    ) -> tuple[list[Observation], list[str], list[str]]:
        observations: list[Observation] = []
        observations.extend(self.browser_observation(b) for b in browsers)
        observations.extend(self.extension_observation(e) for e in extensions)
        observations.extend(self.native_messaging_host_observation(h) for h in hosts)
        observations.extend(self.policy_observation(p) for p in policies)
        observations.extend(self.persistence_observation(p) for p in persistence)
        observations.extend(self.download_observation(d) for d in downloads)
        observations.extend(self.sensitive_db_observation(d) for d in sensitive_dbs)
        return observations, list(gaps), list(errors)
