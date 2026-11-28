"""Tests for the synthetic fixture builders (tests/fixtures/).

Every produced object must be an instance of its shared contract model and
carry only synthetic, schema-conformant values. These tests exercise the
builders, not the product source or any plan document.
"""

from core.contracts import (
    IOC,
    CollectionGap,
    Evidence,
    Finding,
    ModuleResult,
    Observation,
)
from core.contracts.enums import Confidence, IntegrityStatus, ModuleStatus, Severity
from tests.fixtures import (
    make_collection_gap,
    make_evidence,
    make_finding,
    make_ioc,
    make_manifest,
    make_module_result,
    make_observation,
)


def test_make_observation_returns_valid_observation() -> None:
    obs = make_observation()
    assert isinstance(obs, Observation)
    assert obs.observation_id == "obs:synthetic-0001"
    assert obs.module_id == "proc_hunter"
    assert obs.object_type == "process"
    assert obs.attributes == {"pid": 4217, "name": "synthetic"}
    assert obs.evidence_reference is None


def test_make_observation_supports_field_overrides() -> None:
    obs = make_observation(
        object_type="file",
        object_identifier="/tmp/synthetic",
        attributes={"size": 42},
    )
    assert obs.object_type == "file"
    assert obs.object_identifier == "/tmp/synthetic"
    assert obs.attributes == {"size": 42}


def test_make_finding_returns_valid_finding() -> None:
    finding = make_finding()
    assert isinstance(finding, Finding)
    assert finding.finding_id == "finding:synthetic-0001"
    assert finding.rule_id == "MAC-PROC-001"
    assert finding.severity == Severity.MEDIUM
    assert finding.confidence == Confidence.HIGH
    assert finding.status == "new"


def test_make_finding_supports_severity_and_confidence_overrides() -> None:
    finding = make_finding(
        severity=Severity.CRITICAL,
        confidence=Confidence.LOW,
        title="Synthetic critical",
    )
    assert finding.severity == Severity.CRITICAL
    assert finding.confidence == Confidence.LOW
    assert finding.title == "Synthetic critical"


def test_make_evidence_sha256_is_valid_hex() -> None:
    evidence = make_evidence()
    assert isinstance(evidence, Evidence)
    assert len(evidence.sha256) == 64
    assert all(c in "0123456789abcdef" for c in evidence.sha256)
    assert evidence.collection_method == "hash_reference"
    assert evidence.integrity_status == IntegrityStatus.UNVERIFIED


def test_make_evidence_supports_path_overrides() -> None:
    evidence = make_evidence(
        original_path="/Applications/Synthetic.app",
        collected_path="/Applications/Synthetic.app",
        sha256="a" * 64,
    )
    assert evidence.original_path == "/Applications/Synthetic.app"
    assert evidence.sha256 == "a" * 64


def test_make_module_result_defaults_to_success() -> None:
    result = make_module_result()
    assert isinstance(result, ModuleResult)
    assert result.status == ModuleStatus.SUCCESS
    assert result.module_id == "synthetic_mod"
    assert result.module_version == "1.0.0"
    assert result.observations == []
    assert result.findings == []
    assert result.collection_gaps == []


def test_make_module_result_with_findings_and_gaps() -> None:
    finding = make_finding()
    gap = make_collection_gap(resource="/var/log/x", required_permission="root")
    result = make_module_result(
        findings=[finding],
        collection_gaps=[gap],
        status=ModuleStatus.PARTIAL,
    )
    assert result.status == ModuleStatus.PARTIAL
    assert len(result.findings) == 1
    assert result.findings[0].finding_id == finding.finding_id
    assert len(result.collection_gaps) == 1
    assert result.collection_gaps[0].required_permission == "root"


def test_make_collection_gap() -> None:
    gap = make_collection_gap(
        resource="/var/log/system.log",
        reason="Unavailable without root",
        required_permission="root",
    )
    assert isinstance(gap, CollectionGap)
    assert gap.resource == "/var/log/system.log"
    assert gap.required_permission == "root"


def test_make_ioc_hash_only() -> None:
    ioc = make_ioc()
    assert isinstance(ioc, IOC)
    assert ioc.indicator_type == "sha256"
    assert len(ioc.indicator_value) == 64
    assert ioc.confidence == Confidence.MEDIUM
    assert ioc.tags == ["synthetic"]


def test_make_manifest_is_schema_valid() -> None:
    manifest = make_manifest()
    assert manifest.id == "synthetic_mod"
    assert manifest.version == "1.0.0"
    assert manifest.platform.os == "macos"
    assert "arm64" in manifest.platform.architectures
    assert manifest.permissions.root == "optional"
    assert manifest.execution.read_only is True
