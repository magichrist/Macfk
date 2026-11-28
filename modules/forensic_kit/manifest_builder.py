"""Evidence manifest construction and validation (First.md Module 15, T-08-02).

The evidence manifest is the chain-of-custody document for a collection run:
what was collected, where from, when, by what method and tool version, with
SHA-256 hashes and UTC timestamps. Collection failures and permission
limitations are recorded as explicit gaps — never hidden.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.contracts.enums import IntegrityStatus

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _parse_utc(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return False
    return parsed.tzinfo is not None


@dataclass
class EvidenceManifest:
    """Chain-of-custody manifest for one collection run."""

    manifest_id: str
    created_at: str
    module_id: str
    module_version: str
    profile: str
    authorized_scopes: list[str] = field(default_factory=list)
    collection_gaps: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    statistics: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------ serialization

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_id": self.manifest_id,
            "created_at": self.created_at,
            "module_id": self.module_id,
            "module_version": self.module_version,
            "profile": self.profile,
            "authorized_scopes": list(self.authorized_scopes),
            "collection_gaps": list(self.collection_gaps),
            "evidence": list(self.evidence),
            "statistics": dict(self.statistics),
        }

    def write_json(self, path: str | Path) -> None:
        Path(path).write_text(
            json.dumps(self.to_dict(), indent=2, default=str) + "\n",
            encoding="utf-8",
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvidenceManifest:
        return cls(
            manifest_id=data["manifest_id"],
            created_at=data["created_at"],
            module_id=data["module_id"],
            module_version=data["module_version"],
            profile=data["profile"],
            authorized_scopes=list(data.get("authorized_scopes") or []),
            collection_gaps=list(data.get("collection_gaps") or []),
            evidence=list(data.get("evidence") or []),
            statistics=dict(data.get("statistics") or {}),
        )

    @classmethod
    def load_json(cls, path: str | Path) -> EvidenceManifest:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("manifest is not a JSON object")
        return cls.from_dict(data)

    # ------------------------------------------------------------------ validation

    def validate(self) -> list[str]:
        """Return human-readable violations; empty means the manifest validates.

        Checks: unique evidence IDs, SHA-256 format, UTC timestamps, and that
        recorded collection gaps are explicit (never silent failures).
        """
        violations: list[str] = []
        seen_ids: set[str] = set()

        if not _parse_utc(self.created_at):
            violations.append(
                f"manifest created_at is not a UTC timestamp: {self.created_at!r}"
            )

        for index, ev in enumerate(self.evidence):
            ev_id = ev.get("evidence_id")
            if not isinstance(ev_id, str) or not ev_id:
                violations.append(f"evidence[{index}] missing evidence_id")
                continue
            if ev_id in seen_ids:
                violations.append(f"duplicate evidence_id {ev_id!r}")
            seen_ids.add(ev_id)

            sha256 = ev.get("sha256")
            if not isinstance(sha256, str) or not _SHA256_PATTERN.match(sha256):
                violations.append(f"evidence {ev_id}: invalid sha256 {sha256!r}")

            collected_at = ev.get("collected_at")
            if not _parse_utc(collected_at):
                violations.append(
                    f"evidence {ev_id}: collected_at is not a UTC timestamp: {collected_at!r}"
                )

            if not isinstance(ev.get("size"), int) or ev.get("size", 0) < 0:
                violations.append(f"evidence {ev_id}: invalid size")

            if not ev.get("collection_method"):
                violations.append(f"evidence {ev_id}: missing collection_method")

        for index, gap in enumerate(self.collection_gaps):
            if not gap.get("resource"):
                violations.append(f"collection_gap[{index}] missing resource")
            if not gap.get("reason"):
                violations.append(f"collection_gap[{index}] missing reason")

        return violations

    def integrity_summary(self) -> dict[str, int]:
        """Count evidence by integrity status (pre-verification defaults)."""
        counts: dict[str, int] = {"unverified": 0}
        for ev in self.evidence:
            status = ev.get("integrity_status", IntegrityStatus.UNVERIFIED)
            counts[status] = counts.get(status, 0) + 1
        return counts
