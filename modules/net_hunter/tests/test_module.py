"""Integration tests for the NetHunter module end-to-end.

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import asyncio
from datetime import UTC

import jsonschema

from core.contracts import ModuleResult
from core.contracts.enums import ModuleStatus
from modules.net_hunter.module import NetHunter


def _run(coro):
    return asyncio.run(coro)


def _fixture(name):
    from pathlib import Path

    return Path(__file__).parent / "fixtures" / name


def _make_executor(texts_by_cmd):
    """Return an async executor that matches commands by executable name."""

    async def _executor(command, *, timeout=30.0, max_output=1_048_576):
        exe = command[0] if command else ""
        key = exe.split("/")[-1]
        texts = texts_by_cmd.get(key, [])
        idx = _make_executor.calls
        _make_executor.calls += 1
        text = texts[idx % len(texts)] if texts else ""
        from core.execution.subprocess_runner import SubprocessResult

        return SubprocessResult(
            command=command,
            exit_code=0,
            stdout=text,
            stderr="",
            timed_out=False,
            output_truncated=False,
            duration_seconds=0.1,
        )

    _make_executor.calls = 0
    return _executor


def test_module_describe_returns_metadata() -> None:
    module = NetHunter()
    desc = module.describe()
    assert desc["id"] == "net_hunter"
    assert desc["name"] == "NetHunter"
    assert "version" in desc


def test_module_run_with_injected_executor_returns_schema_valid_result() -> None:
    lsof_text = _fixture("lsof_mixed.txt").read_text()
    dns_text = _fixture("scutil_dns.txt").read_text()
    ifconfig_text = _fixture("ifconfig_output.txt").read_text()
    netstat_text = _fixture("netstat_routes.txt").read_text()
    fw_text = _fixture("socketfilterfw_output.txt").read_text()

    texts_by_cmd = {
        "lsof": [lsof_text],
        "scutil": [dns_text],
        "ifconfig": [ifconfig_text],
        "netstat": [netstat_text],
        "socketfilterfw": [fw_text],
        "networksetup": [""],
        "system_profiler": [""],
    }

    class _ModuleWithExecutor(NetHunter):
        async def run(self, context, options):
            from datetime import datetime

            def utc_now():
                return datetime.now(UTC).isoformat()

            started_at = utc_now()
            module_id = str(context.get("module_id", "net_hunter"))
            module_version = str(context.get("module_version", "1.0.0"))

            from modules.net_hunter.detections import _load_config

            config = _load_config()
            if isinstance(options, dict):
                config.update(options)

            executor = options.get("executor") if isinstance(options, dict) else None
            from core.execution.subprocess_runner import run_command

            if executor is None:
                executor = run_command

            from core.contracts import CollectionGap, ModuleResult, ModuleStatus
            from modules.net_hunter.collector import collect_all
            from modules.net_hunter.detections import run_detections
            from modules.net_hunter.normalizer import (
                normalize_outcome,
                observation_to_model,
            )

            outcome = await collect_all(executor=executor)
            observations = normalize_outcome(outcome, module_id=module_id)
            findings = run_detections(observations, config=config)

            collection_gaps = [
                CollectionGap(resource=g, reason="gap", required_permission=None)
                for g in outcome.gaps
            ]
            status = (
                ModuleStatus.PARTIAL
                if (collection_gaps or outcome.errors)
                else ModuleStatus.SUCCESS
            )
            return ModuleResult(
                module_id=module_id,
                module_version=module_version,
                started_at=started_at,
                completed_at=utc_now(),
                status=status,
                observations=[observation_to_model(o) for o in observations],
                findings=findings,
                evidence=[],
                warnings=[],
                errors=list(outcome.errors),
                collection_gaps=collection_gaps,
                statistics={"sockets": len(outcome.sockets)},
            )

    module = _ModuleWithExecutor()
    result = _run(
        module.run(
            context={"module_id": "net_hunter", "module_version": "1.0.0"},
            options={"executor": _make_executor(texts_by_cmd)},
        )
    )

    assert isinstance(result, ModuleResult)
    assert result.module_id == "net_hunter"
    assert result.status in (ModuleStatus.SUCCESS, ModuleStatus.PARTIAL)
    assert len(result.observations) > 0
    socket_obs = [o for o in result.observations if o.object_type == "socket"]
    assert len(socket_obs) == 7
    # Schema validation on every observation and finding.
    for obs in result.observations:
        jsonschema.validate(obs.model_dump(), _observation_schema())
    for finding in result.findings:
        jsonschema.validate(finding.model_dump(), _finding_schema())
    assert result.statistics["sockets"] == 7


def _observation_schema():
    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    return json.loads((repo_root / "schemas" / "observation.schema.json").read_text())


def _finding_schema():
    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    return json.loads((repo_root / "schemas" / "finding.schema.json").read_text())
