"""PersistenceHunter observation normalizer.

Converts :class:`modules.persistence_hunter.models.PersistenceOutcome` into
shared :class:`core.contracts.Observation` instances. Timestamps are UTC.
"""

from __future__ import annotations

import hashlib
from datetime import UTC
from pathlib import Path
from typing import Any

from core.contracts import Evidence
from core.contracts.enums import IntegrityStatus
from core.normalization.pipeline import NormalizationPipeline

from .models import (
    CronEntry,
    LaunchdItem,
    PersistenceOutcome,
)

MODULE_ID = "persistence_hunter"


def _utc_now() -> str:
    from datetime import datetime

    return datetime.now(UTC).isoformat()


def _new_id() -> str:
    from uuid import uuid4

    return uuid4().hex


def _persistence_flags(flags: dict[str, Any]) -> dict[str, Any]:
    return {
        "configured": bool(flags.get("configured", True)),
        "loaded": bool(flags.get("loaded", False)),
        "running": bool(flags.get("running", False)),
        "enabled": bool(flags.get("enabled", True)),
        "condition": bool(flags.get("condition", False)),
        "duplicate_label": bool(flags.get("duplicate_label", False)),
    }


def _normalize_launchd_item(
    item: LaunchdItem,
    module_id: str,
    module_version: str,
    pipeline: NormalizationPipeline,
) -> Any:
    label = item.label or Path(item.source_path).stem
    attributes: dict[str, Any] = {
        "label": label,
        "domain": item.domain,
        "source": "launchd_plist",
        "source_path": item.source_path,
        "source_type": "launchd_plist",
        "persistence": _persistence_flags(item.persistence.model_dump()),
        "executable": {
            "path": item.executable.path,
            "args": item.executable.args,
            "exists": item.executable.exists,
            "sha256": item.executable.sha256,
        },
        "permissions": {
            "uid": item.metadata.uid,
            "gid": item.metadata.gid,
            "owner": item.metadata.owner,
            "group": item.metadata.group,
            "mode": item.metadata.mode,
            "octal": item.metadata.octal,
            "world_writable": item.metadata.world_writable,
            "owned_by_root": item.metadata.owned_by_root,
            "size": item.metadata.size,
        },
        "code_signing": {
            "signed": item.code_signing.signed,
            "status": item.code_signing.status,
            "signer": item.code_signing.signer,
            "team_id": item.code_signing.team_id,
            "signing_identifier": item.code_signing.signing_identifier,
            "notarized": item.code_signing.notarized,
            "authorities": item.code_signing.authorities,
            "error": item.code_signing.error,
        },
        "launchd": {
            "run_at_load": item.launchd.run_at_load,
            "keep_alive": item.launchd.keep_alive,
            "on_demand": item.launchd.on_demand,
            "limit_load_to_session_type": item.launchd.limit_load_to_session_type,
            "start_interval": item.launchd.start_interval,
        },
    }
    evidence_reference = f"{module_id}:launchd_plist:{item.source_path}"
    return pipeline.normalize_observation(
        module_id=module_id,
        source="launchd_plist",
        object_type="persistence_item",
        object_identifier=item.source_path,
        attributes=attributes,
        evidence_reference=evidence_reference,
    )


def _normalize_cron_like(
    entry: CronEntry,
    module_id: str,
    module_version: str,
    pipeline: NormalizationPipeline,
) -> Any:
    commands = entry.commands
    executable_path = commands[0].get("executable_path") if commands else None
    executable_args = commands[0].get("args", []) if commands else []
    attributes: dict[str, Any] = {
        "label": Path(entry.source_path).name,
        "domain": "other",
        "source": entry.source_type,
        "source_path": entry.source_path,
        "source_type": entry.source_type,
        "persistence": {
            "configured": True,
            "loaded": False,
            "running": False,
            "enabled": True,
            "condition": False,
            "duplicate_label": False,
        },
        "executable": {
            "path": executable_path,
            "args": executable_args,
            "exists": entry.executable.exists,
            "sha256": None,
        },
        "commands": [
            {
                "command": command.get("command"),
                "executable_path": command.get("executable_path"),
            }
            for command in commands
        ],
        "permissions": {},
        "code_signing": {"signed": False, "status": "unknown", "signer": None},
        "launchd": {},
    }
    evidence_reference = f"{module_id}:{entry.source_type}:{entry.source_path}"
    return pipeline.normalize_observation(
        module_id=module_id,
        source=entry.source_type,
        object_type="persistence_item",
        object_identifier=entry.source_path,
        attributes=attributes,
        evidence_reference=evidence_reference,
    )


def _normalize_shell_startup(
    entry: dict[str, Any],
    module_id: str,
    module_version: str,
    pipeline: NormalizationPipeline,
) -> Any:
    attributes: dict[str, Any] = {
        "label": Path(entry["source_path"]).name,
        "domain": "user",
        "source": "shell_startup",
        "source_path": entry["source_path"],
        "source_type": "shell_startup",
        "persistence": {
            "configured": True,
            "loaded": False,
            "running": False,
            "enabled": True,
            "condition": False,
            "duplicate_label": False,
        },
        "executable": {"path": None, "args": [], "exists": False, "sha256": None},
        "commands": [],
        "shell_startup": {
            "path": entry["source_path"],
            "references": entry.get("references", []),
        },
        "permissions": {},
        "code_signing": {"signed": False, "status": "unknown", "signer": None},
        "launchd": {},
    }
    evidence_reference = f"{module_id}:shell_startup:{entry['source_path']}"
    return pipeline.normalize_observation(
        module_id=module_id,
        source="shell_startup",
        object_type="persistence_item",
        object_identifier=entry["source_path"],
        attributes=attributes,
        evidence_reference=evidence_reference,
    )


def _normalize_system_extension(
    extension: dict[str, Any],
    module_id: str,
    module_version: str,
    pipeline: NormalizationPipeline,
) -> Any:
    attributes: dict[str, Any] = {
        "label": extension.get("extension_id") or "system_extension",
        "domain": "system",
        "source": "system_extension",
        "source_path": extension.get("extension_id") or "system_extension",
        "source_type": "system_extension",
        "persistence": {
            "configured": True,
            "loaded": False,
            "running": False,
            "enabled": extension.get("state") == "activated",
            "condition": False,
            "duplicate_label": False,
        },
        "executable": {"path": None, "args": [], "exists": False, "sha256": None},
        "commands": [],
        "system_extension": {
            "extension_id": extension.get("extension_id"),
            "team_id": extension.get("team_id"),
            "state": extension.get("state"),
        },
        "permissions": {},
        "code_signing": {"signed": False, "status": "unknown", "signer": None},
        "launchd": {},
    }
    evidence_reference = f"{module_id}:system_extension:{extension.get('extension_id')}"
    return pipeline.normalize_observation(
        module_id=module_id,
        source="system_extension",
        object_type="persistence_item",
        object_identifier=extension.get("extension_id") or "system_extension",
        attributes=attributes,
        evidence_reference=evidence_reference,
    )


def _normalize_profile(
    profile: dict[str, Any],
    module_id: str,
    module_version: str,
    pipeline: NormalizationPipeline,
) -> Any:
    identifier = str(
        profile.get("ProfileIdentifier") or profile.get("identifier") or "profile"
    )
    attributes: dict[str, Any] = {
        "label": identifier,
        "domain": "system",
        "source": "configuration_profile",
        "source_path": identifier,
        "source_type": "configuration_profile",
        "persistence": {
            "configured": True,
            "loaded": False,
            "running": False,
            "enabled": True,
            "condition": False,
            "duplicate_label": False,
        },
        "executable": {"path": None, "args": [], "exists": False, "sha256": None},
        "commands": [],
        "configuration_profile": {
            "identifier": identifier,
            "organization": profile.get("ProfileOrganization"),
        },
        "permissions": {},
        "code_signing": {"signed": False, "status": "unknown", "signer": None},
        "launchd": {},
    }
    evidence_reference = f"{module_id}:configuration_profile:{identifier}"
    return pipeline.normalize_observation(
        module_id=module_id,
        source="configuration_profile",
        object_type="persistence_item",
        object_identifier=identifier,
        attributes=attributes,
        evidence_reference=evidence_reference,
    )


def _normalize_login_item(
    item: dict[str, Any],
    module_id: str,
    module_version: str,
    pipeline: NormalizationPipeline,
) -> Any:
    name = item.get("name") or "login_item"
    attributes: dict[str, Any] = {
        "label": name,
        "domain": "user",
        "source": "login_item",
        "source_path": item.get("source_path", f"login_item:{name}"),
        "source_type": "login_item",
        "persistence": {
            "configured": True,
            "loaded": False,
            "running": False,
            "enabled": True,
            "condition": False,
            "duplicate_label": False,
        },
        "executable": {"path": None, "args": [], "exists": False, "sha256": None},
        "commands": [],
        "login_item": {"name": name},
        "permissions": {},
        "code_signing": {"signed": False, "status": "unknown", "signer": None},
        "launchd": {},
    }
    evidence_reference = f"{module_id}:login_item:{item.get('source_path', name)}"
    return pipeline.normalize_observation(
        module_id=module_id,
        source="login_item",
        object_type="persistence_item",
        object_identifier=item.get("source_path", f"login_item:{name}"),
        attributes=attributes,
        evidence_reference=evidence_reference,
    )


def normalize_outcome(
    outcome: PersistenceOutcome,
    module_id: str = MODULE_ID,
    module_version: str = "1.0.0",
) -> tuple[list[Any], list[Evidence]]:
    """Return ``(observations, evidence)`` for a collection outcome.

    Evidence is a hash reference for each collected property list (content is
    never copied, only hashed).
    """
    pipeline = NormalizationPipeline()
    observations: list[Any] = []

    for item in outcome.items:
        observations.append(
            _normalize_launchd_item(item, module_id, module_version, pipeline)
        )
    for entry in outcome.cron:
        observations.append(
            _normalize_cron_like(entry, module_id, module_version, pipeline)
        )
    for entry in outcome.at_jobs:
        observations.append(
            _normalize_cron_like(entry, module_id, module_version, pipeline)
        )
    for entry in outcome.shell_startup:
        observations.append(
            _normalize_shell_startup(entry, module_id, module_version, pipeline)
        )
    for extension in outcome.system_extensions:
        observations.append(
            _normalize_system_extension(extension, module_id, module_version, pipeline)
        )
    for profile in outcome.profiles:
        observations.append(
            _normalize_profile(profile, module_id, module_version, pipeline)
        )
    for item in outcome.login_items:
        observations.append(
            _normalize_login_item(item, module_id, module_version, pipeline)
        )

    # ------------------------------------------------------------------ evidence (hash references only)
    evidence: list[Evidence] = []
    now = _utc_now()
    for item in outcome.items:
        try:
            digest = hashlib.sha256(Path(item.source_path).read_bytes()).hexdigest()
        except OSError:
            continue
        evidence.append(
            Evidence(
                evidence_id=f"ev:{digest[:16]}",
                source=module_id,
                original_path=item.source_path,
                collected_path=item.source_path,
                sha256=digest,
                size=Path(item.source_path).stat().st_size,
                collected_at=now,
                collection_method="hash_reference",
                tool_version=module_version,
                metadata={"source_type": "launchd_plist", "label": item.label},
                integrity_status=IntegrityStatus.UNVERIFIED,
            )
        )

    return observations, evidence
