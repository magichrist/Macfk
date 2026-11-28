"""Tests for ExtensionHunter normalization."""

from __future__ import annotations

from extension_hunter.models import ExtensionInfo, ExtensionOutcome
from extension_hunter.normalizer import normalize_outcome


def test_normalize_system_extension():
    outcome = ExtensionOutcome(
        system_extensions=[
            ExtensionInfo(
                bundle_id="at.obdev.littlesnitch.networkextension",
                team_id="MLZF7K7B5R",
                version="6.5/7303",
                state="activated enabled",
                type="network_extension",
                signed=True,
                is_apple=False,
                executable_path="/Library/SystemExtensions/MLZF7K7B5R/at.obdev.littlesnitch.networkextension",
            )
        ]
    )
    observations = normalize_outcome(outcome)
    assert len(observations) == 1
    obs = observations[0]
    assert obs["object_type"] == "network_extension"
    assert obs["attributes"]["bundle_id"] == "at.obdev.littlesnitch.networkextension"
    assert obs["attributes"]["signed"] is True
    assert obs["attributes"]["is_apple"] is False


def test_normalize_kernel_extension():
    outcome = ExtensionOutcome(
        kernel_extensions=[
            ExtensionInfo(
                bundle_id="com.example.thirdparty.kext",
                version="1.0.0",
                state="loaded",
                type="kernel_extension",
            )
        ]
    )
    observations = normalize_outcome(outcome)
    assert len(observations) == 1
    obs = observations[0]
    assert obs["object_type"] == "kernel_extension"
    assert obs["attributes"]["bundle_id"] == "com.example.thirdparty.kext"
    assert obs["attributes"]["state"] == "loaded"


def test_normalize_empty():
    assert normalize_outcome(ExtensionOutcome()) == []
