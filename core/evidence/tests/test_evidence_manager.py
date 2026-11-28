"""Tests for the Evidence Manager (T-01-08).

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import hashlib
from pathlib import Path

from core.contracts.enums import IntegrityStatus
from core.evidence.evidence_manager import EvidenceManager


def _write_artifact(path: Path, content: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_register_evidence_records_hash_and_metadata(tmp_path) -> None:
    mgr = EvidenceManager(evidence_root=tmp_path / "evidence")
    original = _write_artifact(tmp_path / "artifacts" / "sample.txt", b"evidence bytes")

    evidence = mgr.register_evidence(
        source="test_collector",
        original_path=original,
        collection_method="copy",
        tool_version="test/1.0.0",
        metadata={"note": "synthetic"},
    )

    assert evidence.sha256 == _sha256(original)
    assert evidence.size == len(b"evidence bytes")
    assert evidence.integrity_status == IntegrityStatus.UNVERIFIED
    assert evidence.source == "test_collector"
    assert evidence.metadata == {"note": "synthetic"}
    # The collected copy exists and matches the original.
    assert Path(evidence.collected_path).exists()
    assert _sha256(Path(evidence.collected_path)) == evidence.sha256
    # Original untouched.
    assert original.read_bytes() == b"evidence bytes"


def test_verify_integrity_detects_tampering_and_missing(tmp_path) -> None:
    mgr = EvidenceManager(evidence_root=tmp_path / "evidence")
    original = _write_artifact(tmp_path / "artifacts" / "sample.txt", b"evidence bytes")
    evidence = mgr.register_evidence(
        source="c",
        original_path=original,
        collection_method="copy",
        tool_version="t/1.0.0",
    )

    assert mgr.verify_integrity(evidence.evidence_id) == IntegrityStatus.VERIFIED

    # Tamper with the collected copy.
    Path(evidence.collected_path).write_bytes(b"tampered")
    assert mgr.verify_integrity(evidence.evidence_id) == IntegrityStatus.TAMPERED

    # Remove the collected copy entirely.
    Path(evidence.collected_path).unlink()
    assert mgr.verify_integrity(evidence.evidence_id) == IntegrityStatus.MISSING


def test_evidence_reference_resolves_to_registered_record(tmp_path) -> None:
    mgr = EvidenceManager(evidence_root=tmp_path / "evidence")
    original = _write_artifact(tmp_path / "artifacts" / "sample.txt", b"x")
    evidence = mgr.register_evidence(
        source="c",
        original_path=original,
        collection_method="copy",
        tool_version="t/1.0.0",
    )

    resolved = mgr.get_evidence(evidence.evidence_id)
    assert resolved is not None
    assert resolved.evidence_id == evidence.evidence_id
    assert resolved.sha256 == evidence.sha256
    assert mgr.get_evidence("does-not-exist") is None


def test_list_evidence_and_source_filter(tmp_path) -> None:
    mgr = EvidenceManager(evidence_root=tmp_path / "evidence")
    a = _write_artifact(tmp_path / "artifacts" / "a.txt", b"aaa")
    b = _write_artifact(tmp_path / "artifacts" / "b.txt", b"bbb")
    mgr.register_evidence(
        source="collector_a",
        original_path=a,
        collection_method="copy",
        tool_version="t/1.0.0",
    )
    mgr.register_evidence(
        source="collector_b",
        original_path=b,
        collection_method="copy",
        tool_version="t/1.0.0",
    )
    assert len(mgr.list_evidence()) == 2
    assert len(mgr.list_evidence(source="collector_a")) == 1
    assert mgr.list_evidence(source="collector_a")[0].source == "collector_a"


def test_relationships_between_evidence(tmp_path) -> None:
    mgr = EvidenceManager(evidence_root=tmp_path / "evidence")
    a = _write_artifact(tmp_path / "artifacts" / "a.txt", b"aaa")
    b = _write_artifact(tmp_path / "artifacts" / "b.txt", b"bbb")
    ea = mgr.register_evidence(
        source="c", original_path=a, collection_method="copy", tool_version="t/1.0.0"
    )
    eb = mgr.register_evidence(
        source="c", original_path=b, collection_method="copy", tool_version="t/1.0.0"
    )
    assert mgr.add_relationship(ea.evidence_id, eb.evidence_id, "extracted_from")
    rels = mgr.relationships(ea.evidence_id)
    assert rels == [
        {"related_evidence_id": eb.evidence_id, "relationship": "extracted_from"}
    ]
    # Unknown evidence cannot be related.
    assert not mgr.add_relationship("nope", eb.evidence_id, "extracted_from")


def test_register_missing_original_raises(tmp_path) -> None:
    mgr = EvidenceManager(evidence_root=tmp_path / "evidence")
    try:
        mgr.register_evidence(
            source="c",
            original_path=tmp_path / "artifacts" / "missing.txt",
            collection_method="copy",
            tool_version="t/1.0.0",
        )
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("missing original should raise FileNotFoundError")
