"""Python-side consumer for framed Endpoint Security events.

Receives length-prefixed JSON frames over a local Unix domain socket (wire
format defined in Sources/EndpointSecurityCollector/EventFraming.swift),
validates every event against the shared MacSOC Event contract
(core.contracts.Event / schemas/event.schema.json) and pushes validated
events onto a queue for the Python platform.

`core.contracts` and `schemas/` are read-only dependencies of agent-09; this
module only imports them to prove contract alignment, never edits them.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import threading
from pathlib import Path
from queue import Empty, Queue

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in __import__("sys").path:
    __import__("sys").path.insert(0, str(REPO_ROOT))

from typing import Self

import jsonschema

from core.contracts.models import Event  # read-only: frozen shared contract

SCHEMA_PATH = REPO_ROOT / "schemas" / "event.schema.json"
HEADER_SIZE = 4
DEFAULT_MAX_FRAME_SIZE = 16 * 1024 * 1024

# macOS refuses AF_UNIX connect() with ECONNREFUSED when the listen queue is
# full.  The single accept thread may still be draining a previous producer
# (e.g. one that just sent an oversized frame), so the kernel needs room to
# queue new clients independently of the handler.  A backlog of 1 made the
# "reject bad frame -> reconnect" path a race; keep a generous queue instead.
LISTEN_BACKLOG = 128


class EventConsumer:
    """Unix domain socket server consuming framed MacSOC events."""

    def __init__(
        self,
        socket_path: str | os.PathLike[str],
        max_frame_size: int = DEFAULT_MAX_FRAME_SIZE,
    ) -> None:
        self.socket_path = str(socket_path)
        self.max_frame_size = max_frame_size
        self.queue: Queue[dict] = Queue()
        self.received = 0
        self.invalid_events = 0
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._accept_ready = threading.Event()
        with open(SCHEMA_PATH, "r", encoding="utf-8") as fh:
            self._schema = json.load(fh)

    def start(self) -> None:
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(self.socket_path)
        os.chmod(self.socket_path, 0o600)
        self._server.listen(LISTEN_BACKLOG)
        self._server.settimeout(0.5)
        self._stop.clear()
        self._accept_ready.clear()
        self._thread = threading.Thread(
            target=self._run, name="macsoc-es-consumer", daemon=True
        )
        self._thread.start()
        # Do not hand control back to the caller until the accept loop is
        # live; otherwise an immediately connecting producer can race thread
        # startup. The listener itself is already accepting into the backlog.
        if not self._accept_ready.wait(timeout=5.0):
            raise RuntimeError("event consumer accept loop failed to start")

    def _run(self) -> None:
        assert self._server is not None
        # Set before the first accept(): start() waits on this, and the
        # socket is already listening, so no connection can slip through.
        self._accept_ready.set()
        while not self._stop.is_set():
            try:
                conn, _ = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(1.0)
                buf = bytearray()
                drop_connection = False
                while not self._stop.is_set() and not drop_connection:
                    try:
                        chunk = conn.recv(65536)
                    except TimeoutError:
                        continue
                    if not chunk:
                        break
                    buf += chunk
                    while len(buf) >= HEADER_SIZE:
                        (length,) = struct.unpack_from("!I", buf, 0)
                        if length > self.max_frame_size:
                            # Oversized frame: malformed producer. Drop this
                            # connection *immediately* and return to accept()
                            # without waiting for more data from a client
                            # that may never close, so the next client is
                            # serviced without delay.
                            self.invalid_events += 1
                            drop_connection = True
                            break
                        if len(buf) < HEADER_SIZE + length:
                            break
                        payload = bytes(buf[HEADER_SIZE : HEADER_SIZE + length])
                        del buf[: HEADER_SIZE + length]
                        self.received += 1
                        self._handle_payload(payload)

    def _handle_payload(self, payload: bytes) -> None:
        try:
            obj = json.loads(payload.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("event payload is not an object")
            jsonschema.validate(obj, self._schema)
            # Read-only alignment check against the frozen Pydantic contract.
            Event.model_validate(obj)
        except Exception:
            self.invalid_events += 1
            return
        self.queue.put(obj)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None

    def receive(self, timeout: float = 5.0) -> dict | None:
        try:
            return self.queue.get(timeout=timeout)
        except Empty:
            return None

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.stop()
