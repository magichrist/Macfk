"""Tests for the normalization pipeline (T-01-05)."""

import jsonschema

from core.contracts import Observation
from core.contracts.models import Event
from core.normalization.pipeline import NormalizationPipeline

SCHEMAS = {
    "observation": {
        "type": "object",
        "required": [
            "observation_id",
            "module_id",
            "source",
            "timestamp",
            "object_type",
            "object_identifier",
            "attributes",
        ],
        "properties": {
            "observation_id": {"type": "string"},
            "module_id": {"type": "string"},
            "source": {"type": "string"},
            "timestamp": {"type": "string", "format": "date-time"},
            "object_type": {"type": "string"},
            "object_identifier": {"type": "string"},
            "attributes": {"type": "object"},
            "evidence_reference": {"type": ["string", "null"]},
        },
        "additionalProperties": True,
    },
    "event": {
        "type": "object",
        "required": [
            "event_id",
            "timestamp",
            "event_type",
            "process_identity",
            "event_source",
        ],
        "properties": {
            "event_id": {"type": "string"},
            "timestamp": {"type": "string", "format": "date-time"},
            "event_type": {"type": "string"},
            "process_identity": {"type": "object"},
            "event_source": {"type": "string"},
        },
        "additionalProperties": True,
    },
}


def _validate(instance: dict, schema: dict) -> None:
    jsonschema.validate(instance, schema)


def test_normalize_observation_schema_valid() -> None:
    pipe = NormalizationPipeline()
    obs = pipe.normalize_observation(
        module_id="proc_hunter",
        source="ps",
        object_type="process",
        object_identifier="1234",
        attributes={"name": "python", "ppid": 1},
    )
    assert isinstance(obs, Observation)
    _validate(obs.model_dump(), SCHEMAS["observation"])
    assert obs.module_id == "proc_hunter"
    assert obs.source == "ps"
    assert obs.attributes == {"name": "python", "ppid": 1}


def test_normalize_observation_defaults_timestamp_and_id() -> None:
    pipe = NormalizationPipeline()
    obs = pipe.normalize_observation(
        module_id="m", source="s", object_type="t", object_identifier="i"
    )
    assert obs.observation_id  # generated
    # Timestamp is parseable UTC.
    from datetime import datetime

    datetime.fromisoformat(obs.timestamp)


def test_normalize_event_process_identity_includes_pid_and_start_time() -> None:
    pipe = NormalizationPipeline()
    evt = pipe.normalize_event(
        event_type="process_exec",
        event_source="audit",
        process_identity=pipe.normalize_process_identity(
            42,
            name="python",
            path="/usr/bin/python3",
            uid=501,
            start_time="2026-01-01T00:00:00+00:00",
        ),
    )
    assert isinstance(evt, Event)
    _validate(evt.model_dump(), SCHEMAS["event"])
    pi = evt.process_identity
    assert pi["pid"] == 42
    assert pi["start_time"] == "2026-01-01T00:00:00+00:00"
    assert pi["name"] == "python"
    assert pi["path"] == "/usr/bin/python3"
    assert pi["uid"] == 501


def test_normalize_event_defaults() -> None:
    pipe = NormalizationPipeline()
    evt = pipe.normalize_event(
        event_type="file_modified",
        event_source="fsevents",
        process_identity={"pid": 1},
    )
    assert evt.event_id  # generated
    assert evt.process_identity == {"pid": 1}
    assert evt.user_identity == {}
    assert evt.event_source == "fsevents"
