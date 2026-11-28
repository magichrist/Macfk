"""Tests for PersistenceHunter normalization. Synthetic fixtures only."""

from __future__ import annotations

import hashlib
from pathlib import Path

from persistence_hunter.models import (
    CodeSigningInfo,
    CronEntry,
    ExecutableMeta,
    FileMetadata,
    LaunchdItem,
    LaunchdKeys,
    PersistenceFlags,
    PersistenceOutcome,
)
from persistence_hunter.normalizer import MODULE_ID, normalize_outcome

from core.contracts import Observation


def _launchd_item(**overrides):
    data = {
        "domain": "user",
        "source_path": str(
            Path(__file__).parent
            / "fixtures"
            / "plists"
            / "user"
            / "com.example.temp.plist"
        ),
        "label": "com.example.temp",
        "plist": {"Label": "com.example.temp"},
        "metadata": FileMetadata(),
        "persistence": PersistenceFlags(
            enabled=True, loaded=True, duplicate_label=False
        ),
        "executable": ExecutableMeta(
            path="/tmp/evil.app/Contents/MacOS/evil",
            args=[],
            exists=True,
            sha256="deadbeef",
        ),
        "code_signing": CodeSigningInfo(
            signed=False,
            status="unsigned",
            signer="none",
            team_id=None,
            signing_identifier=None,
            authorities=[],
            error=None,
        ),
        "launchd": LaunchdKeys(run_at_load=True),
    }
    data.update(overrides)
    return LaunchdItem(**data)


def _outcome(*items):
    return PersistenceOutcome(items=list(items))


def test_normalize_outcome_returns_observations():
    observations, _evidence = normalize_outcome(
        _outcome(_launchd_item()), MODULE_ID, "1.0.0"
    )
    assert len(observations) == 1
    obs = observations[0]
    assert isinstance(obs, Observation)
    assert obs.module_id == MODULE_ID
    assert obs.source == "launchd_plist"
    assert obs.object_type == "persistence_item"
    assert obs.object_identifier.endswith("com.example.temp.plist")
    assert obs.evidence_reference is not None
    assert obs.timestamp


def test_normalize_launchd_item_attributes():
    observations, _ = normalize_outcome(_outcome(_launchd_item()), MODULE_ID, "1.0.0")
    attributes = observations[0].attributes
    assert attributes["label"] == "com.example.temp"
    assert attributes["domain"] == "user"
    assert attributes["source_path"].endswith("com.example.temp.plist")
    assert attributes["persistence"]["enabled"] is True
    assert attributes["persistence"]["loaded"] is True
    assert attributes["persistence"]["duplicate_label"] is False
    assert attributes["executable"]["path"] == "/tmp/evil.app/Contents/MacOS/evil"
    assert attributes["executable"]["exists"] is True
    assert attributes["executable"]["sha256"] == "deadbeef"
    assert attributes["code_signing"]["signed"] is False
    assert attributes["code_signing"]["status"] == "unsigned"
    assert attributes["code_signing"]["signer"] == "none"
    assert attributes["launchd"]["run_at_load"] is True


def test_normalize_disabled_and_duplicate_flags():
    disabled = _launchd_item(
        label="com.example.disabled",
        persistence=PersistenceFlags(enabled=False, loaded=False),
    )
    dup_a = _launchd_item(
        label="com.example.dup",
        source_path=str(
            Path(__file__).parent
            / "fixtures"
            / "plists"
            / "dup"
            / "com.example.dup.a.plist"
        ),
        persistence=PersistenceFlags(enabled=True, duplicate_label=True),
    )
    dup_b = _launchd_item(
        label="com.example.dup",
        source_path=str(
            Path(__file__).parent
            / "fixtures"
            / "plists"
            / "dup"
            / "com.example.dup.b.plist"
        ),
        persistence=PersistenceFlags(enabled=True, duplicate_label=True),
    )
    observations, _ = normalize_outcome(
        _outcome(disabled, dup_a, dup_b), MODULE_ID, "1.0.0"
    )
    assert len(observations) == 3  # no silent dedup; flag is carried on each
    enabled_states = [o.attributes["persistence"]["enabled"] for o in observations]
    assert False in enabled_states
    dup_states = [o.attributes["persistence"]["duplicate_label"] for o in observations]
    assert dup_states.count(True) == 2


def test_normalize_cron_and_at_entries():
    from persistence_hunter.models import PersistenceFlags as PF

    cron = CronEntry(
        source_path="/etc/crontab",
        source_type="crontab",
        content="* * * * * root /usr/libexec/periodic\n",
        commands=[
            {
                "command": "/usr/libexec/periodic",
                "executable_path": "/usr/libexec/periodic",
                "args": [],
            }
        ],
        executable=ExecutableMeta(
            path="/usr/libexec/periodic", args=[], exists=True, sha256=None
        ),
        persistence=PF(),
    )
    observations, _ = normalize_outcome(
        PersistenceOutcome(cron=[cron]), MODULE_ID, "1.0.0"
    )
    assert len(observations) == 1
    obs = observations[0]
    assert obs.source == "crontab"
    assert obs.attributes["executable"]["path"] == "/usr/libexec/periodic"
    assert obs.attributes["persistence"]["enabled"] is True


def test_normalize_evidence_hashes_source_file():
    plist_path = (
        Path(__file__).parent
        / "fixtures"
        / "plists"
        / "system"
        / "com.apple.sysd.plist"
    )
    item = _launchd_item(
        label="com.apple.sysd",
        source_path=str(plist_path),
        persistence=PersistenceFlags(enabled=True),
    )
    _, evidence = normalize_outcome(_outcome(item), MODULE_ID, "1.0.0")
    assert len(evidence) == 1
    digest = hashlib.sha256(plist_path.read_bytes()).hexdigest()
    assert evidence[0].sha256 == digest
    assert evidence[0].source == MODULE_ID
    assert evidence[0].original_path == str(plist_path)
    assert evidence[0].collection_method == "hash_reference"
    assert len(evidence[0].evidence_id) == len("ev:") + 16


def test_normalize_outcome_empty():
    observations, evidence = normalize_outcome(PersistenceOutcome(), MODULE_ID, "1.0.0")
    assert observations == []
    assert evidence == []
