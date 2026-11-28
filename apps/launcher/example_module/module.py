"""Example module implementing the SecurityModule contract (T-01-11).

A minimal, read-only module that returns a schema-valid ModuleResult with an
observation, a finding, and an evidence reference. Nothing is modified on the
host; the evidence record merely references its sample artifact.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

from core.contracts import Evidence, Finding, ModuleResult, Observation
from core.contracts.enums import Confidence, ModuleStatus, Severity

HERE = Path(__file__).resolve().parent


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


class ExampleModule:
    def describe(self) -> dict:
        return {
            "id": "example_mod",
            "name": "Example Module",
            "version": "1.0.0",
            "description": (
                "Example module demonstrating the shared SecurityModule contract."
            ),
        }

    async def run(self, context: dict, options: dict) -> ModuleResult:
        now = _utc_now()
        artifact = HERE / "sample_artifact.txt"
        if artifact.exists():
            size = artifact.stat().st_size
            sha256 = hashlib.sha256(artifact.read_bytes()).hexdigest()
        else:
            size = 0
            sha256 = "0" * 64

        observation = Observation(
            observation_id="example-obs-1",
            module_id="example_mod",
            source="example",
            timestamp=now,
            object_type="example_artifact",
            object_identifier=artifact.name,
            attributes={"size": size},
            evidence_reference="example:e-1",
        )

        finding = Finding(
            finding_id="example-finding-1",
            rule_id="EXAMPLE-001",
            module_id="example_mod",
            title="Example finding",
            description="The example module observed its sample artifact.",
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            status="new",
            first_seen=now,
            last_seen=now,
            related_observations=[observation.observation_id],
            evidence_references=["example:e-1"],
            explanation="Demonstrates a schema-valid Finding produced by a module.",
        )

        evidence = Evidence(
            evidence_id="example:e-1",
            source="example_mod",
            original_path=str(artifact),
            collected_path=str(artifact),
            sha256=sha256,
            size=size,
            collected_at=now,
            collection_method="reference",
            tool_version="example_mod/1.0.0",
            metadata={},
            integrity_status="unverified",
        )

        return ModuleResult(
            module_id="example_mod",
            module_version="1.0.0",
            started_at=context.get("started_at", now),
            completed_at=now,
            status=ModuleStatus.SUCCESS,
            observations=[observation],
            findings=[finding],
            evidence=[evidence],
            warnings=[],
            errors=[],
            collection_gaps=[],
            statistics={"artifacts_seen": 1},
        )


def create_module() -> ExampleModule:
    return ExampleModule()
