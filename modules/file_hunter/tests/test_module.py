"""Module-level tests for FileHunter.run() (T-05-06).

Drives the module end-to-end on synthetic fixtures and asserts the schema-valid
ModuleResult shape: observations, evidence (hash references only), and
collection gaps for skipped resources.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from core.contracts import ModuleResult
from modules.file_hunter.module import FileHunter


def _run(
    module: FileHunter, paths: list[str], options: dict | None = None
) -> ModuleResult:
    return asyncio.run(
        module.run(
            {"module_id": "file_hunter", "module_version": "1.0.0"},
            {"paths": paths, **(options or {})},
        )
    )


def test_run_produces_valid_module_result(tmp_path: Path) -> None:
    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(b"x" * 1000)
    module = FileHunter()
    result = _run(module, [str(tmp_path)])
    assert isinstance(result, ModuleResult)
    assert result.module_id == "file_hunter"
    assert result.module_version == "1.0.0"
    assert result.status in ("SUCCESS", "PARTIAL")
    assert result.statistics["items_collected"] >= 1
    assert result.statistics["items_hashed"] >= 1
    assert len(result.observations) == result.statistics["items_collected"]
    # Evidence is hash references only, never file copies.
    assert len(result.evidence) == result.statistics["items_hashed"]
    for ev in result.evidence:
        assert ev.source == "file_hunter"
        assert ev.collected_path == ev.original_path  # read-only reference
    assert result.statistics["findings"] == 0  # no rules match a bare binary


def test_skipped_path_becomes_collection_gap(tmp_path: Path) -> None:
    module = FileHunter()
    result = _run(module, [str(tmp_path / "does_not_exist.bin")])
    assert len(result.collection_gaps) == 1
    assert result.collection_gaps[0].resource.endswith("does_not_exist.bin")
    assert result.collection_gaps[0].reason == "path does not exist"
    assert result.status == "PARTIAL"


def test_baseline_option_flows_through(tmp_path: Path) -> None:
    file_path = tmp_path / "tracked.bin"
    file_path.write_bytes(b"same")
    module = FileHunter()
    result = _run(
        module,
        [str(file_path)],
        options={"baseline": {str(file_path): "0" * 64}},
    )
    observations_by_id = {
        o.object_identifier: o.attributes for o in result.observations
    }
    assert observations_by_id[str(file_path)]["baseline_status"] == "changed"
