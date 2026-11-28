"""ForensicKit module entry point (First.md Module 15).

Implements the :class:`core.contracts.SecurityModule` protocol: independent,
read-only live-response triage and forensic evidence collection. Original
artifacts are never modified; copies are hashed with SHA-256 and registered
with chain-of-custody metadata.

Public entry points expected by the Module Manager:
- :func:`create_module` (preferred) or module-level :data:`MODULE`.
"""

from __future__ import annotations

import json
import sys
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Allow this module to run standalone (e.g. loaded by the Module Manager from
# any working directory) as well as under pytest from the repository root.
_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parent.parent
for _candidate in (_HERE, _REPO_ROOT):
    _candidate_str = str(_candidate)
    if _candidate_str not in sys.path:
        sys.path.insert(0, _candidate_str)

import yaml

from core.contracts import ModuleResult, Observation
from core.contracts.enums import ModuleStatus
from core.evidence.evidence_manager import EvidenceManager
from modules.forensic_kit.collector import DEFAULT_PROFILE, ForensicCollector
from modules.forensic_kit.manifest_builder import EvidenceManifest
from modules.forensic_kit.packager import InvestigationPackage

MODULE_ID = "forensic_kit"
MODULE_VERSION = "1.0.0"


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _load_config() -> dict[str, Any]:
    config_path = _HERE / "config.yaml"
    if not config_path.is_file():
        return {}
    data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


class ForensicKit:
    """Live-response triage and forensic evidence collection."""

    def __init__(
        self,
        evidence_root: str | Path | None = None,
        config: dict[str, Any] | None = None,
        storage: Any = None,
    ):
        self._evidence_root = (
            Path(evidence_root)
            if evidence_root
            else Path("evidence_store") / "forensic_kit"
        )
        self._config = dict(config or _load_config())
        self._storage = storage

    # ------------------------------------------------------------------ protocol

    def describe(self) -> dict[str, Any]:
        """Return static module metadata (First.md §5.3)."""
        return {
            "id": MODULE_ID,
            "name": "ForensicKit",
            "version": MODULE_VERSION,
            "description": (
                "Live-response triage and forensic evidence collection: "
                "collection profiles (basic/standard/forensic), system, "
                "process, network and persistence snapshots, log, quarantine, "
                "FSEvents, TCC and browser artifacts where authorized, app "
                "metadata, accounts, extensions and file metadata, SHA-256 "
                "evidence hashing, chain-of-custody manifests and integrity-"
                "verified ZIP investigation packages."
            ),
            "platform": {"os": "macos", "architectures": ["arm64", "x86_64"]},
            "execution": {"mode": "snapshot", "read_only": True, "timeout": 600},
            "permissions": {
                "root": "optional",
                "full_disk_access": "optional",
                "notes": (
                    "Root and Full Disk Access are optional. Without them, "
                    "protected paths are reported as collection gaps and the "
                    "module reports PARTIAL rather than pretending full "
                    "coverage. Browser and TCC artifacts require explicit "
                    "scope selection."
                ),
            },
            "dependencies": [],
            "outputs": ["observation", "evidence", "evidence_reference"],
            "read_only": True,
        }

    async def run(
        self, context: dict[str, Any], options: dict[str, Any] | None = None
    ) -> ModuleResult:
        """Execute ForensicKit and return a schema-valid :class:`ModuleResult`."""
        options = options or {}
        context = dict(context)
        context.setdefault("module_id", MODULE_ID)
        context.setdefault("module_version", MODULE_VERSION)
        started_at = context.get("started_at") or _utc_now()

        profiles = self._config.get("profiles", {})
        profile = options.get(
            "profile", self._config.get("default_profile", DEFAULT_PROFILE)
        )
        if profile not in profiles:
            profile = DEFAULT_PROFILE

        authorized = set(options.get("authorized_scopes", []))
        evidence_root = options.get("evidence_root", self._evidence_root)

        em = EvidenceManager(evidence_root=evidence_root, storage=self._storage)
        collector = ForensicCollector(
            em, tool_version=MODULE_VERSION, config=self._config
        )
        outcome = await collector.collect(profile=profile, authorized_scopes=authorized)

        observations: list[Observation] = list(outcome.observations)
        errors = list(outcome.errors)

        # ------------------------------------------------------------------ evidence manifest
        manifest = EvidenceManifest(
            manifest_id=uuid.uuid4().hex,
            created_at=_utc_now(),
            module_id=MODULE_ID,
            module_version=MODULE_VERSION,
            profile=profile,
            authorized_scopes=sorted(authorized),
            collection_gaps=[gap.model_dump() for gap in outcome.gaps],
            evidence=[ev.model_dump() for ev in em.list_evidence()],
            statistics=dict(outcome.statistics),
        )
        manifest_violations = manifest.validate()
        errors.extend(manifest_violations)

        # Register the manifest file itself as evidence so the investigation
        # package is self-describing. The manifest is a derived artifact and is
        # clearly marked as such.
        with tempfile.NamedTemporaryFile(
            prefix="macsoc-manifest-", suffix=".json", delete=False
        ) as handle:
            handle.write(json.dumps(manifest.to_dict(), indent=2).encode("utf-8"))
            manifest_staging = Path(handle.name)
        try:
            manifest_evidence = em.register_evidence(
                source="forensic_kit",
                original_path=manifest_staging,
                collection_method="manifest_generation",
                tool_version=MODULE_VERSION,
                metadata={
                    "profile": profile,
                    "authorized_scopes": sorted(authorized),
                    "artifact_type": "evidence_manifest",
                },
            )
        except Exception as exc:
            errors.append(
                f"failed to register evidence manifest: {type(exc).__name__}: {exc}"
            )
            manifest_evidence = None

        if manifest_evidence is not None:
            observations.append(
                Observation(
                    observation_id=uuid.uuid4().hex,
                    module_id=MODULE_ID,
                    source="evidence_manifest",
                    timestamp=_utc_now(),
                    object_type="evidence_manifest",
                    object_identifier=manifest.manifest_id,
                    attributes={
                        "profile": profile,
                        "authorized_scopes": sorted(authorized),
                        "evidence_count": len(manifest.evidence),
                        "gap_count": len(manifest.collection_gaps),
                    },
                    evidence_reference=manifest_evidence.evidence_id,
                )
            )

        # ------------------------------------------------------------------ persistence to shared storage
        storage = self._storage or context.get("storage")
        if storage is not None:
            try:
                for obs in observations:
                    storage.add_observation(
                        observation_id=obs.observation_id,
                        module_id=obs.module_id,
                        source=obs.source,
                        timestamp=obs.timestamp,
                        object_type=obs.object_type,
                        object_identifier=obs.object_identifier,
                        attributes=obs.attributes,
                        evidence_reference=obs.evidence_reference,
                    )
            except Exception as exc:
                errors.append(
                    f"failed to persist observations: {type(exc).__name__}: {exc}"
                )

        # ------------------------------------------------------------------ optional investigation package export
        package_path = options.get("package_export")
        package_summary = None
        if package_path:
            try:
                packager = InvestigationPackage(
                    max_size_mb=int(self._config.get("max_package_size_mb", 1000))
                )
                package_summary = packager.export(manifest, em, package_path)
            except Exception as exc:
                errors.append(
                    f"failed to export investigation package: {type(exc).__name__}: {exc}"
                )

        collection_gaps = list(outcome.gaps)
        status = (
            ModuleStatus.PARTIAL
            if (collection_gaps or errors)
            else ModuleStatus.SUCCESS
        )

        return ModuleResult(
            module_id=MODULE_ID,
            module_version=MODULE_VERSION,
            started_at=started_at,
            completed_at=_utc_now(),
            status=status,
            observations=observations,
            findings=[],  # ForensicKit collects evidence; it does not run detection rules.
            evidence=list(em.list_evidence()),
            warnings=[],
            errors=errors,
            collection_gaps=collection_gaps,
            statistics={
                **outcome.statistics,
                "manifest_id": manifest.manifest_id,
                "manifest_violations": manifest_violations,
                "package": package_summary,
            },
        )


def create_module() -> ForensicKit:
    """Factory used by the Module Manager to instantiate this module."""
    return ForensicKit()


MODULE = ForensicKit()
