"""Tests for the Python-side Endpoint Security event consumer.

The consumer speaks the length-prefixed JSON framing defined by
Sources/EndpointSecurityCollector/EventFraming.swift and validates every
event against the shared MacSOC Event contract (read-only import of
core.contracts.models.Event + schemas/event.schema.json).
"""

from __future__ import annotations

import json
import socket
import struct

from event_consumer import EventConsumer

from core.contracts.models import Event

HEADER_SIZE = 4


def frame(obj: dict) -> bytes:
    payload = json.dumps(obj).encode("utf-8")
    return struct.pack("!I", len(payload)) + payload


def base_event(event_id: str = "evt-1") -> dict:
    return {
        "event_id": event_id,
        "timestamp": "2026-11-27T12:00:00Z",
        "event_type": "process_exec",
        "process_identity": {
            "pid": 4242,
            "name": "bash",
            "path": "/bin/bash",
            "uid": 501,
        },
        "user_identity": {"uid": 501, "username": "alice"},
        "object_identity": {"path": "/tmp/script.sh"},
        "event_source": "Endpoint Security",
    }


def send_all(socket_path: str, data: bytes) -> None:
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.connect(socket_path)
    conn.sendall(data)
    conn.close()


def test_consumer_receives_typed_events(consumer_path):
    consumer = EventConsumer(consumer_path)
    consumer.start()
    try:
        events = [base_event(f"evt-{i}") for i in range(3)]
        send_all(consumer_path, b"".join(frame(e) for e in events))

        received = []
        for _ in range(3):
            event = consumer.receive(timeout=5.0)
            assert event is not None, "consumer did not deliver all events"
            received.append(event)

        assert [e["event_id"] for e in received] == ["evt-0", "evt-1", "evt-2"]
        assert consumer.received == 3
        assert consumer.invalid_events == 0

        # Every delivered event validates against the shared Event contract.
        for event in received:
            Event.model_validate(event)
            assert event["event_source"] == "Endpoint Security"
    finally:
        consumer.stop()


def test_consumer_validates_event_shape(consumer_path):
    """Events missing a contract-required field are counted invalid, never
    delivered, and the consumer keeps running."""
    consumer = EventConsumer(consumer_path)
    consumer.start()
    try:
        good = base_event("evt-good")
        bad = dict(good)
        del bad["event_id"]  # event_id is required by the contract

        send_all(consumer_path, frame(good) + frame(bad) + frame(good))

        received = [consumer.receive(timeout=5.0) for _ in range(2)]
        assert all(e is not None for e in received)
        assert [e["event_id"] for e in received] == ["evt-good", "evt-good"]
        assert consumer.received == 3
        assert consumer.invalid_events == 1

        # Contract validation still applies to delivered events.
        for event in received:
            Event.model_validate(event)
    finally:
        consumer.stop()


def test_consumer_handles_fragmented_delivery(consumer_path):
    consumer = EventConsumer(consumer_path)
    consumer.start()
    try:
        data = frame(base_event("evt-frag"))

        # Deliver one byte at a time to exercise incremental reassembly.
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.connect(consumer_path)
        for byte in data:
            conn.sendall(bytes([byte]))
        conn.close()

        event = consumer.receive(timeout=5.0)
        assert event is not None
        assert event["event_id"] == "evt-frag"
        Event.model_validate(event)
        assert consumer.received == 1
        assert consumer.invalid_events == 0
    finally:
        consumer.stop()


def test_consumer_rejects_oversized_frame(consumer_path):
    consumer = EventConsumer(consumer_path, max_frame_size=300)
    consumer.start()
    try:
        # Header claims a payload beyond the limit; connection should be
        # dropped and the consumer should stay alive for the next client.
        header = struct.pack("!I", 10_000)
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.connect(consumer_path)
        conn.sendall(header + b"\x00" * 20)
        conn.close()

        # New client can still connect and deliver a valid event.
        small = dict(base_event("evt-after"))
        small["object_identity"] = {}
        small["user_identity"] = {}
        send_all(consumer_path, frame(small))
        event = consumer.receive(timeout=5.0)
        assert event is not None
        assert event["event_id"] == "evt-after"
        assert consumer.received == 1
        assert consumer.invalid_events == 1
        Event.model_validate(event)
    finally:
        consumer.stop()


def test_consumer_reconnects_after_repeated_oversized_frames(consumer_path):
    """Regression: rejecting a malformed producer must never leave the
    listener unable to accept the next client. Several bad clients and one
    good client connect back-to-back with no sleeps and no retries, so the
    accept queue must absorb them while the single handler thread drains
    each rejected connection.
    """
    consumer = EventConsumer(consumer_path, max_frame_size=300)
    consumer.start()
    try:
        oversized = struct.pack("!I", 10_000) + b"\x00" * 20
        for _ in range(8):
            send_all(consumer_path, oversized)

        good = dict(base_event("evt-after-burst"))
        good["object_identity"] = {}
        good["user_identity"] = {}
        send_all(consumer_path, frame(good))

        event = consumer.receive(timeout=5.0)
        assert event is not None, "consumer stopped accepting after oversized frames"
        assert event["event_id"] == "evt-after-burst"
        Event.model_validate(event)
        assert consumer.received == 1
        assert consumer.invalid_events == 8
    finally:
        consumer.stop()


def test_no_events_when_no_producer(consumer_path):
    consumer = EventConsumer(consumer_path)
    consumer.start()
    try:
        assert consumer.receive(timeout=1.0) is None
        assert consumer.received == 0
    finally:
        consumer.stop()
