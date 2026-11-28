"""Tests for the evidence manifest and investigation package (agent-08, T-08-02 / T-08-03).

Covers: manifest validation (bad hashes, missing timestamps, duplicate ids),
package export, integrity verification (tampered/missing detection), and
evidence deduplication. Synthetic fixtures only.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

from core.contracts import Evidence
from core.contracts.enums import IntegrityStatus
from modules.forensic_kit.manifest_builder import EvidenceManifest
from modules.forensic_kit.packager import InvestigationPackage


def _evidence(
    tmp_path: Path, evidence_id: str, contents: bytes, tamper: bool = False
) -> Evidence:
    collected = tmp_path / "collected" / f"{evidence_id}.bin"
    collected.parent.mkdir(parents=True, exist_ok=True)
    if tamper:
        collected.write_bytes(contents + b"tampered")
    else:
        collected.write_bytes(contents)
    import hashlib

    return Evidence(
        evidence_id=evidence_id,
        source="synthetic",
        original_path=str(collected),
        collected_path=str(collected),
        sha256=hashlib.sha256(contents).hexdigest(),
        size=len(contents),
        collected_at="2026-01-01T00:00:00+00:00",
        collection_method="synthetic",
        tool_version="forensic_kit/1.0.0",
    )


def test_manifest_validates(tmp_path):
    manifest = EvidenceManifest(
        manifest_id="manifest-1",
        created_at="2026-01-01T00:00:00+00:00",
        module_id="forensic_kit",
        module_version="1.0.0",
        profile="basic",
        evidence=[
            {
                "evidence_id": "ev-1",
                "source": "synthetic",
                "original_path": str(tmp_path / "a.txt"),
                "collected_path": str(tmp_path / "a.txt"),
                "sha256": "a" * 64,
                "size": 1,
                "collected_at": "2026-01-01T00:00:00+00:00",
                "collection_method": "synthetic",
                "tool_version": "1.0.0",
            }
        ],
    )
    assert manifest.validate() == []
    assert manifest.integrity_summary()["unverified"] == 1


def test_manifest_rejects_bad_hash_and_missing_fields():
    manifest = EvidenceManifest(
        manifest_id="manifest-1",
        created_at="not-a-timestamp",
        module_id="forensic_kit",
        module_version="1.0.0",
        profile="basic",
        evidence=[
            {
                "evidence_id": "ev-1",
                "sha256": "not-a-hash",
                "collected_at": "not-a-timestamp",
                "size": -1,
            }
        ],
    )
    violations = manifest.validate()
    assert any("created_at" in v for v in violations)
    assert any("sha256" in v for v in violations)
    assert any("collected_at" in v for v in violations)
    assert any("invalid size" in v for v in violations)


def test_manifest_rejects_duplicate_evidence_ids():
    manifest = EvidenceManifest(
        manifest_id="manifest-1",
        created_at="2026-01-01T00:00:00+00:00",
        module_id="forensic_kit",
        module_version="1.0.0",
        profile="basic",
        evidence=[
            {
                "evidence_id": "ev-1",
                "sha256": "a" * 64,
                "collected_at": "2026-01-01T00:00:00+00:00",
                "size": 0,
                "collection_method": "x",
                "tool_version": "1",
            },
            {
                "evidence_id": "ev-1",
                "sha256": "b" * 64,
                "collected_at": "2026-01-01T00:00:00+00:00",
                "size": 0,
                "collection_method": "x",
                "tool_version": "1",
            },
        ],
    )
    violations = manifest.validate()
    assert any("duplicate" in v for v in violations)


def test_package_export_and_verification(tmp_path):
    em_dir = tmp_path / "evidence_root"
    e1 = _evidence(em_dir, "ev-1", b"synthetic artifact one")
    e2 = _evidence(em_dir, "ev-2", b"synthetic artifact two")
    # Duplicate content under a different id: deduplicated at package time.
    e3 = Evidence(
        evidence_id="ev-3",
        source="synthetic",
        original_path=e1.collected_path,
        collected_path=e1.collected_path,
        sha256=e1.sha256,
        size=e1.size,
        collected_at=e1.collected_at,
        collection_method="synthetic",
        tool_version="1.0.0",
    )

    manifest = EvidenceManifest(
        manifest_id="manifest-pkg",
        created_at="2026-01-01T00:00:00+00:00",
        module_id="forensic_kit",
        module_version="1.0.0",
        profile="basic",
        evidence=[e.model_dump() for e in (e1, e2, e3)],
    )

    package_path = tmp_path / "package.zip"
    summary = InvestigationPackage().export(manifest, [e1, e2, e3], package_path)
    assert summary.evidence_entries == 3
    assert summary.deduplicated == 1
    assert package_path.is_file()
    assert summary.zip_bytes > 0

    results = InvestigationPackage().verify(package_path)
    assert results == {
        "ev-1": IntegrityStatus.VERIFIED,
        "ev-2": IntegrityStatus.VERIFIED,
        "ev-3": IntegrityStatus.VERIFIED,
    }


def test_package_verification_detects_tampered_artifact(tmp_path):
    package_path = tmp_path / "package.zip"
    e1 = _evidence(tmp_path, "ev-1", b"original contents")
    manifest = EvidenceManifest(
        manifest_id="manifest-tamper",
        created_at="2026-01-01T00:00:00+00:00",
        module_id="forensic_kit",
        module_version="1.0.0",
        profile="basic",
        evidence=[e1.model_dump()],
    )
    InvestigationPackage().export(manifest, [e1], package_path)

    # Tamper with a packaged evidence member after export.
    with zipfile.ZipFile(package_path) as archive:
        manifest_bytes = archive.read("manifest.json")
        kept = []
        for name in archive.namelist():
            if name.startswith("evidence/ev-1/"):
                kept.append((name, b"tampered contents"))
            else:
                kept.append((name, archive.read(name)))
    with zipfile.ZipFile(package_path, "w") as archive:
        archive.writestr("manifest.json", manifest_bytes)
        for name, data in kept:
            archive.writestr(name, data)

    results = InvestigationPackage().verify(package_path)
    assert results["ev-1"] == IntegrityStatus.TAMPERED


def test_package_verification_reports_missing_artifact(tmp_path):
    package_path = tmp_path / "package.zip"
    e1 = _evidence(tmp_path, "ev-1", b"original contents")
    manifest = EvidenceManifest(
        manifest_id="manifest-missing",
        created_at="2026-01-01T00:00:00+00:00",
        module_id="forensic_kit",
        module_version="1.0.0",
        profile="basic",
        evidence=[e1.model_dump()],
    )
    InvestigationPackage().export(manifest, [e1], package_path)

    with zipfile.ZipFile(package_path) as archive:
        manifest_bytes = archive.read("manifest.json")
        kept = [
            (name, archive.read(name))
            for name in archive.namelist()
            if not name.startswith("evidence/ev-1/")
        ]
    with zipfile.ZipFile(package_path, "w") as archive:
        archive.writestr("manifest.json", manifest_bytes)
        for name, data in kept:
            archive.writestr(name, data)

    results = InvestigationPackage().verify(package_path)
    assert results["ev-1"] == IntegrityStatus.MISSING


def test_package_structure_is_documented():
    structure = InvestigationPackage.structure()
    assert structure["format"] == "ZIP"
    assert "manifest.json" in structure["layout"]
    assert "evidence/<evidence_id>/<evidence_id>_<filename>" in structure["layout"]
    assert "TAMPERED" in structure["verification"]
    assert "MISSING" in structure["verification"]
