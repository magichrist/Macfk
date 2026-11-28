"""Tests for LogHunter normalization.

Synthetic fixtures only; nothing depends on the developer's live Mac.
"""

import jsonschema

from core.contracts import Observation
from core.contracts.models import Event
from modules.log_hunter.models import LogHunterOutcome, LogRecord
from modules.log_hunter.normalizer import (
    normalize_outcome,
    normalize_record,
    observation_to_model,
    record_to_event,
)


def _record(**overrides) -> LogRecord:
    data = {
        "timestamp": "2026-01-01T10:00:00+00:00",
        "process": "sudo",
        "pid": 100,
        "process_start_time": "2026-01-01T09:00:00+00:00",
        "subsystem": "com.apple.sudo",
        "category": "auth",
        "event_type": "sudo",
        "message": "user alice ran /usr/bin/su",
        "user": "alice",
        "uid": 501,
    }
    data.update(overrides)
    return LogRecord(**data)


def test_normalize_record_event_shaped_attributes() -> None:
    obs = normalize_record(_record())
    assert obs["object_type"] == "log_event"
    assert obs["module_id"] == "log_hunter"
    assert obs["source"] == "unified_log"
    assert obs["attributes"]["event_type"] == "sudo"
    assert obs["attributes"]["message"] == "user alice ran /usr/bin/su"
    assert obs["attributes"]["event_source"] == "unified_log"
    assert obs["evidence_reference"] is not None


def test_normalize_record_process_identity_has_pid_and_start_time() -> None:
    obs = normalize_record(_record())
    identity = obs["attributes"]["process_identity"]
    assert identity["pid"] == 100
    assert identity["start_time"] == "2026-01-01T09:00:00+00:00"
    assert identity["name"] == "sudo"


def test_normalize_record_user_and_object_identity() -> None:
    obs = normalize_record(_record())
    assert obs["attributes"]["user_identity"]["uid"] == 501
    assert obs["attributes"]["user_identity"]["username"] == "alice"
    assert obs["attributes"]["object_identity"]["subsystem"] == "com.apple.sudo"
    assert obs["attributes"]["object_identity"]["category"] == "auth"


def test_normalize_outcome_converts_all_records() -> None:
    outcome = LogHunterOutcome(
        records=[_record(), _record(event_type="crash", message="boom")]
    )
    observations = normalize_outcome(outcome)
    assert len(observations) == 2
    assert all(o["object_type"] == "log_event" for o in observations)
    types = [o["attributes"]["event_type"] for o in observations]
    assert "sudo" in types and "crash" in types


def test_observation_to_model_validates() -> None:
    obs = normalize_record(_record())
    model = observation_to_model(obs)
    assert isinstance(model, Observation)
    assert model.object_type == "log_event"


def test_record_to_event_conforms_to_event_schema() -> None:
    event = record_to_event(_record())
    assert isinstance(event, Event)
    assert event.event_type == "sudo"
    assert event.process_identity["pid"] == 100
    assert event.process_identity["start_time"] == "2026-01-01T09:00:00+00:00"
    assert event.timestamp == "2026-01-01T10:00:00+00:00"
    # jsonschema conformance
    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[3]
    schema = json.loads((repo_root / "schemas" / "event.schema.json").read_text())
    jsonschema.validate(event.model_dump(), schema)


def test_record_to_event_minimal_without_pid() -> None:
    event = record_to_event(
        LogRecord(timestamp="2026-01-01T10:00:00+00:00", message="hi")
    )
    assert event.event_type == "log_entry"
    assert event.process_identity == {}  # no pid, no name
