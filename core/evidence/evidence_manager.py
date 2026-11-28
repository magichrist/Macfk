"""Evidence management (First.md §4.6).

Responsibilities:

* Evidence registration with SHA-256 hashing at collection time.
* Integrity verification (re-hash and compare; missing/tampered/unverified).
* Collection metadata: timestamps, source, method, tool version.
* Source tracking and evidence-to-evidence relationships.
* Evidence references that resolve to registered records.

No passwords, tokens, cookies, or auth secrets are ever stored here.
"""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts import Evidence
from core.contracts.enums import IntegrityStatus


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _new_id() -> str:
    from uuid import uuid4

    return uuid4().hex


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class EvidenceRelationship:
    evidence_id: str
    related_evidence_id: str
    relationship: str  # e.g. "parent_of", "extracted_from", "duplicate_of"


class EvidenceManager:
    """Register and verify collected evidence.

    The original artifact is never modified or deleted by this manager; a copy
    is placed at ``collected_path`` and the SHA-256 is computed over the
    original bytes so collection itself cannot alter the evidence.
    """

    def __init__(
        self,
        evidence_root: str | Path | None = None,
        storage: Any = None,
    ):
        self._evidence_root = (
            Path(evidence_root) if evidence_root else Path.cwd() / "evidence_store"
        )
        self._storage = storage
        self._records: dict[str, Evidence] = {}
        self._relationships: list[EvidenceRelationship] = []

    # ------------------------------------------------------------------ registration

    def register_evidence(
        self,
        *,
        source: str,
        original_path: str | Path,
        collection_method: str,
        tool_version: str,
        collected_path: str | Path | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> Evidence:
        """Register an artifact as evidence.

        Returns the schema-valid :class:`core.contracts.Evidence` record. The
        artifact is copied to ``collected_path`` (defaulting to a
        content-addressed location under the evidence root) and its SHA-256 is
        recorded.
        """
        original = Path(original_path)
        if not original.exists():
            raise FileNotFoundError(f"original artifact not found: {original}")
        if not original.is_file():
            raise IsADirectoryError(f"original artifact is not a file: {original}")

        sha256 = _sha256_file(original)
        size = original.stat().st_size
        evidence_id = _new_id()

        if collected_path is None:
            collected_path = (
                self._evidence_root / evidence_id / f"{evidence_id}_{original.name}"
            )
        collected = Path(collected_path)
        collected.parent.mkdir(parents=True, exist_ok=True)
        # Copy (never move): the original stays untouched for re-verification.
        shutil.copyfile(original, collected)

        now = _utc_now()
        evidence = Evidence(
            evidence_id=evidence_id,
            source=source,
            original_path=str(original),
            collected_path=str(collected),
            sha256=sha256,
            size=size,
            collected_at=now,
            collection_method=collection_method,
            tool_version=tool_version,
            metadata=metadata or {},
            integrity_status=IntegrityStatus.UNVERIFIED,
        )
        self._records[evidence_id] = evidence

        if self._storage is not None:
            self._storage.add_evidence(
                evidence_id=evidence_id,
                source=source,
                original_path=str(original),
                collected_path=str(collected),
                sha256=sha256,
                size=size,
                collected_at=now,
                collection_method=collection_method,
                tool_version=tool_version,
                metadata=metadata or {},
                integrity_status="unverified",
            )
        return evidence

    # ------------------------------------------------------------------ integrity

    def verify_integrity(self, evidence_id: str) -> IntegrityStatus:
        """Re-hash the collected artifact and update integrity_status.

        Returns the resulting :class:`core.contracts.enums.IntegrityStatus`:
        ``verified``, ``tampered``, or ``missing``.
        """
        evidence = self._records.get(evidence_id)
        if evidence is None:
            raise KeyError(f"unknown evidence id: {evidence_id}")

        collected = Path(evidence.collected_path)
        if not collected.exists():
            status = IntegrityStatus.MISSING
        else:
            current = _sha256_file(collected)
            status = (
                IntegrityStatus.VERIFIED
                if current == evidence.sha256
                else IntegrityStatus.TAMPERED
            )

        updated = Evidence.model_validate(evidence.model_dump())
        updated.integrity_status = status
        self._records[evidence_id] = updated
        return status

    # ------------------------------------------------------------------ read

    def get_evidence(self, evidence_id: str) -> Evidence | None:
        """Resolve an evidence reference to its registered record."""
        return self._records.get(evidence_id)

    def list_evidence(self, source: str | None = None) -> list[Evidence]:
        records = list(self._records.values())
        if source is not None:
            records = [r for r in records if r.source == source]
        return sorted(records, key=lambda r: r.collected_at)

    # ------------------------------------------------------------------ relationships

    def add_relationship(
        self, evidence_id: str, related_evidence_id: str, relationship: str
    ) -> bool:
        if evidence_id not in self._records or related_evidence_id not in self._records:
            return False
        if evidence_id == related_evidence_id:
            return False
        self._relationships.append(
            EvidenceRelationship(evidence_id, related_evidence_id, relationship)
        )
        return True

    def relationships(self, evidence_id: str) -> list[dict[str, str]]:
        return [
            {
                "related_evidence_id": r.related_evidence_id,
                "relationship": r.relationship,
            }
            for r in self._relationships
            if r.evidence_id == evidence_id
        ]
