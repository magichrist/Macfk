"""ProcHunter observation normalizer.

Converts :class:`modules.proc_hunter.models.ProcessOutcome` into shared
:class:`core.contracts.Observation` instances. Timestamps are UTC.
"""

from __future__ import annotations

from datetime import UTC
from pathlib import Path
from typing import Any

from core.contracts import Evidence
from core.contracts.enums import IntegrityStatus
from core.normalization.pipeline import NormalizationPipeline

from .models import CodeSigningInfo, ExecutableMeta, ProcessMeta, ProcessOutcome

MODULE_ID = "proc_hunter"


def _utc_now() -> str:
    from datetime import datetime

    return datetime.now(UTC).isoformat()


def _new_id() -> str:
    from uuid import uuid4

    return uuid4().hex


def _executable_attr(meta: ExecutableMeta) -> dict[str, Any]:
    return {
        "path": meta.path,
        "args": meta.args,
        "exists": meta.exists,
        "sha256": meta.sha256,
    }


def _normalize_process(
    proc: ProcessMeta,
    parent: ProcessMeta | None,
    executable: ExecutableMeta | None,
    code_signing: CodeSigningInfo,
    module_id: str,
    module_version: str,
    pipeline: NormalizationPipeline,
) -> Any:
    executable_attr = (
        _executable_attr(executable)
        if executable is not None
        else {
            "path": proc.path,
            "args": proc.args,
            "exists": False,
            "sha256": None,
        }
    )
    attributes: dict[str, Any] = {
        "process": {
            "pid": proc.pid,
            "ppid": proc.ppid,
            "uid": proc.uid,
            "gid": proc.gid,
            "user": proc.user,
            "group": proc.group,
            "name": proc.name,
            "path": proc.path,
            "args": proc.args,
            "start_time": proc.start_time,
            "cpu_percent": proc.cpu_percent,
            "mem_bytes": proc.mem_bytes,
        },
        "parent": {
            "pid": parent.pid if parent else None,
            "name": parent.name if parent else None,
            "path": parent.path if parent else None,
        },
        "executable": executable_attr,
        "code_signing": {
            "signed": code_signing.signed,
            "status": code_signing.status,
            "signer": code_signing.signer,
            "team_id": code_signing.team_id,
            "signing_identifier": code_signing.signing_identifier,
            "notarized": code_signing.notarized,
            "authorities": code_signing.authorities,
            "error": code_signing.error,
        },
    }
    evidence_reference = f"{module_id}:process:{proc.pid}"
    return pipeline.normalize_observation(
        module_id=module_id,
        source="ps",
        object_type="process",
        object_identifier=str(proc.pid),
        attributes=attributes,
        evidence_reference=evidence_reference,
    )


def normalize_outcome(
    outcome: ProcessOutcome,
    module_id: str = MODULE_ID,
    module_version: str = "1.0.0",
) -> tuple[list[Any], list[Evidence]]:
    """Return ``(observations, evidence)`` for a process collection outcome.

    Evidence is a hash reference for each executable the collector hashed.
    """
    pipeline = NormalizationPipeline()
    observations: list[Any] = []
    parent_by_pid = {proc.pid: proc for proc in outcome.processes}

    for proc in outcome.processes:
        parent = parent_by_pid.get(proc.ppid) if proc.ppid is not None else None
        signing = outcome.code_signing.get(proc.path, CodeSigningInfo())
        executable = outcome.executables.get(proc.path) if proc.path else None
        observations.append(
            _normalize_process(
                proc, parent, executable, signing, module_id, module_version, pipeline
            )
        )

    # ------------------------------------------------------------------ evidence (hash references only)
    evidence: list[Evidence] = []
    now = _utc_now()
    for meta in outcome.executables.values():
        if not meta.path or not meta.exists or meta.sha256 is None:
            continue
        try:
            size = Path(meta.path).stat().st_size
        except OSError:
            size = 0
        evidence.append(
            Evidence(
                evidence_id=f"ev:{meta.sha256[:16]}",
                source=module_id,
                original_path=meta.path,
                collected_path=meta.path,
                sha256=meta.sha256,
                size=size,
                collected_at=now,
                collection_method="hash_reference",
                tool_version=module_version,
                metadata={"source_type": "executable"},
                integrity_status=IntegrityStatus.UNVERIFIED,
            )
        )

    return observations, evidence
