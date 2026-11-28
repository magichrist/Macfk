"""A synthetic example module implementing the SecurityModule protocol surface."""

from __future__ import annotations

from datetime import UTC

from core.contracts import ModuleResult, Observation
from core.contracts.enums import ModuleStatus


def create_module():
    return GoodMod()


class GoodMod:
    def describe(self):
        return {"id": "good_mod"}

    async def run(self, context, options):
        from datetime import datetime

        now = datetime.now(UTC).isoformat()
        return ModuleResult(
            module_id="good_mod",
            module_version="1.0.0",
            started_at=now,
            completed_at=now,
            status=ModuleStatus.SUCCESS,
            observations=[
                Observation(
                    observation_id="obs-1",
                    module_id="good_mod",
                    source="test",
                    timestamp=now,
                    object_type="test",
                    object_identifier="1",
                    attributes={},
                )
            ],
            findings=[],
            evidence=[],
            warnings=[],
            errors=[],
            collection_gaps=[],
            statistics={},
        )
