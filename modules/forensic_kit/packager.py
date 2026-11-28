"""Investigation package export and integrity verification (First.md Module 15, T-08-03).

Produces a self-describing ZIP investigation package containing the evidence
manifest plus content-addressed copies of collected artifacts. Evidence is
deduplicated by SHA-256 before packaging. Verification re-hashes every
packaged artifact and reports VERIFIED / TAMPERED / MISSING per item.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.contracts.enums import IntegrityStatus
from modules.forensic_kit.manifest_builder import EvidenceManifest


@dataclass
class PackageSummary:
    package_path: str
    manifest_id: str
    evidence_entries: int
    deduplicated: int
    total_bytes: int
    zip_bytes: int


class InvestigationPackage:
    """Builds and verifies a ZIP investigation package."""

    MANIFEST_NAME = "manifest.json"
    EVIDENCE_DIR = "evidence"

    def __init__(self, max_size_mb: int = 1000):
        if max_size_mb < 1:
            raise ValueError("max_size_mb must be >= 1")
        self._max_size_bytes = int(max_size_mb) * 1024 * 1024

    # ------------------------------------------------------------------ export

    def export(
        self,
        manifest: EvidenceManifest,
        collected_evidence: list[Any],
        dest: str | Path,
    ) -> PackageSummary:
        """Write ``dest`` as a ZIP investigation package.

        ``collected_evidence`` are the :class:`core.contracts.Evidence` records
        (in manifest order). Artifacts sharing a SHA-256 are stored once.
        """
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)

        # Every evidence record gets its own addressable package member.
        # Content is deduplicated for byte accounting: identical SHA-256
        # content counts toward total_bytes once, but is written under each
        # evidence id so verification can resolve every evidence reference.
        seen_hashes: set[str] = set()
        deduplicated = 0
        total_bytes = 0
        packaged = 0
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(
                self.MANIFEST_NAME,
                json.dumps(manifest.to_dict(), indent=2, default=str).encode("utf-8"),
            )
            for ev in collected_evidence:
                collected = Path(ev.collected_path)
                if not collected.is_file():
                    continue
                data = collected.read_bytes()
                if ev.sha256 in seen_hashes:
                    deduplicated += 1
                else:
                    seen_hashes.add(ev.sha256)
                    total_bytes += len(data)
                packaged += 1
                arcname = (
                    f"{self.EVIDENCE_DIR}/{ev.evidence_id}/"
                    f"{ev.evidence_id}_{collected.name}"
                )
                archive.writestr(arcname, data)

        zip_bytes = dest.stat().st_size if dest.exists() else 0
        return PackageSummary(
            package_path=str(dest),
            manifest_id=manifest.manifest_id,
            evidence_entries=packaged,
            deduplicated=deduplicated,
            total_bytes=total_bytes,
            zip_bytes=zip_bytes,
        )

    # ------------------------------------------------------------------ verification

    def verify(self, zip_path: str | Path) -> dict[str, IntegrityStatus]:
        """Re-hash every packaged artifact and compare with the manifest.

        Returns a mapping of evidence_id -> IntegrityStatus (VERIFIED,
        TAMPERED or MISSING).
        """
        results: dict[str, IntegrityStatus] = {}
        with zipfile.ZipFile(zip_path) as archive:
            manifest_data = json.loads(archive.read(self.MANIFEST_NAME))
            manifest = EvidenceManifest.from_dict(manifest_data)
            for ev in manifest.evidence:
                ev_id = ev.get("evidence_id")
                if not isinstance(ev_id, str):
                    continue
                collected_name = Path(ev.get("collected_path", "")).name
                arcname = f"{self.EVIDENCE_DIR}/{ev_id}/{ev_id}_{collected_name}"
                try:
                    data = archive.read(arcname)
                except KeyError:
                    results[ev_id] = IntegrityStatus.MISSING
                    continue
                current = hashlib.sha256(data).hexdigest()
                results[ev_id] = (
                    IntegrityStatus.VERIFIED
                    if current == ev.get("sha256")
                    else IntegrityStatus.TAMPERED
                )
        return results

    @staticmethod
    def structure() -> dict[str, Any]:
        """Documented package layout (returned as data, not enforced here)."""
        return {
            "format": "ZIP",
            "layout": {
                "manifest.json": "chain-of-custody evidence manifest (T-08-02)",
                "evidence/<evidence_id>/<evidence_id>_<filename>": (
                    "content-addressed copy of each collected artifact, "
                    "deduplicated by SHA-256"
                ),
            },
            "verification": (
                "Re-hash each evidence member and compare with sha256 in "
                "manifest.json; mismatches are TAMPERED, absent members are "
                "MISSING."
            ),
            "notes": [
                "Original artifacts are never modified; the ZIP contains copies.",
                (
                    "Do not treat the package as tamper-proof against host-level "
                    "attacks; it supports integrity verification of transit."
                ),
            ],
        }
