"""Tests for PrivacyHunter normalization."""

from __future__ import annotations

from privacy_hunter.models import AppIdentity, CollectionOutcome, TCCEntry
from privacy_hunter.normalizer import normalize_outcome, observation_to_model

from core.contracts import Observation


def _outcome() -> CollectionOutcome:
    return CollectionOutcome(
        entries=[
            TCCEntry(
                purpose="Accessibility",
                bundle_id="com.example.app",
                client_type="0",
                granted=True,
                auth_value=2,
                last_modified="1700000000",
                policy_id="kTCCServiceAccessibility",
            )
        ],
        apps={
            "com.example.app": AppIdentity(
                bundle_id="com.example.app",
                path="/Applications/Example.app",
                signed=True,
                team_id="TEAM123",
                signing_identifier="com.example.app",
                authorities=["Apple Mac OS Application Signing"],
                is_apple=True,
            )
        },
        db_path="/Users/me/Library/Application Support/com.apple.TCC/TCC.db",
    )


def test_normalize_outcome_keys():
    observations = normalize_outcome(_outcome())
    assert len(observations) == 1
    obs = observations[0]
    for key in (
        "observation_id",
        "module_id",
        "source",
        "timestamp",
        "object_type",
        "object_identifier",
        "attributes",
        "evidence_reference",
    ):
        assert key in obs
    assert obs["module_id"] == "privacy_hunter"
    assert obs["object_type"] == "tcc_permission"
    assert obs["object_identifier"] == "com.example.app/Accessibility"


def test_normalize_outcome_attributes():
    observations = normalize_outcome(_outcome())
    attributes = observations[0]["attributes"]
    assert attributes["purpose"] == "Accessibility"
    assert attributes["bundle_id"] == "com.example.app"
    assert attributes["granted"] is True
    assert attributes["bundle_signed"] is True
    assert attributes["team_id"] == "TEAM123"
    assert attributes["is_apple"] is True


def test_normalize_outcome_unknown_app():
    outcome = CollectionOutcome(
        entries=[
            TCCEntry(
                purpose="Full Disk Access",
                bundle_id="com.example.unknown",
                granted=True,
                auth_value=2,
            )
        ],
        apps={},
    )
    observations = normalize_outcome(outcome)
    attributes = observations[0]["attributes"]
    assert attributes["bundle_signed"] is False
    assert attributes["team_id"] is None
    assert attributes["is_apple"] is False
    assert attributes["app_path"] is None


def test_observation_to_model_is_valid():
    observations = normalize_outcome(_outcome())
    model = observation_to_model(observations[0])
    assert isinstance(model, Observation)
    model.model_validate(model.model_dump())
