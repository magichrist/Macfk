"""Integration tests for the LogHunter module end-to-end.

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import asyncio

import jsonschema

from core.contracts import ModuleResult
from core.contracts.enums import ModuleStatus
from modules.log_hunter.module import LogHunter

FIXTURE_DIR = "modules/log_hunter/tests/fixtures"


def _run(coro):
    return asyncio.run(coro)


def _schema(name):
    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    return json.loads((repo_root / "schemas" / name).read_text())


def test_module_describe_returns_metadata() -> None:
    module = LogHunter()
    desc = module.describe()
    assert desc["id"] == "log_hunter"
    assert desc["name"] == "LogHunter"
    assert "version" in desc


def test_module_run_with_fixture_returns_schema_valid_result() -> None:
    module = LogHunter()
    result = _run(
        module.run(
            context={"module_id": "log_hunter", "module_version": "1.0.0"},
            options={"fixture_dir": FIXTURE_DIR},
        )
    )

    assert isinstance(result, ModuleResult)
    assert result.module_id == "log_hunter"
    assert result.status in (ModuleStatus.SUCCESS, ModuleStatus.PARTIAL)
    assert len(result.observations) > 0
    log_obs = [o for o in result.observations if o.object_type == "log_event"]
    assert len(log_obs) > 0

    # Every observation and finding validates against its schema.
    for obs in result.observations:
        jsonschema.validate(obs.model_dump(), _schema("observation.schema.json"))
    for finding in result.findings:
        jsonschema.validate(finding.model_dump(), _schema("finding.schema.json"))

    # Repeated auth failures for bob should be detected (6 failures, threshold 5).
    finding_ids = [f.rule_id for f in result.findings]
    assert "MAC-LOG-REPEATED_AUTH_FAILURES" in finding_ids, finding_ids


def test_module_run_missing_fixture_returns_partial_with_gap() -> None:
    module = LogHunter()
    result = _run(
        module.run(
            context={"module_id": "log_hunter", "module_version": "1.0.0"},
            options={"fixture_dir": "/nonexistent/dir"},
        )
    )
    assert result.status == ModuleStatus.PARTIAL
    assert len(result.collection_gaps) >= 1
    assert any(gap.resource == "unified_log_fixture" for gap in result.collection_gaps)
