"""Topic synchronization center.

Two backends are provided:

* ``RedisTopicSync`` - a dependency-free RESP client speaking to a real Redis
  server.  It is used when ``SMF_REDIS_URL`` (or ``--redis``) is configured and
  makes the publisher/subscriber coordination work across processes/hosts.
* ``LocalTopicSync`` - an in-process queue plus an append-only JSONL file.  It
  keeps the demo runnable without Redis while preserving the exact same message
  contract; external processes can tail the file.
"""

from __future__ import annotations

import json
import os
import queue
import socket
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from smf.config import SMFConfig
from smf.model import TopicEvent


class TopicSubscription:
    def __init__(self, name: str) -> None:
        self.name = name
        self.queue: "queue.Queue[TopicEvent]" = queue.Queue(maxsize=1024)
        self.received = 0
        self.last_nonce: str | None = None

    def put(self, event: TopicEvent) -> None:
        # Redis echoes our own publish back to the listener thread; avoid
        # delivering the same topic twice to an in-process endpoint.
        if event.nonce and event.nonce == self.last_nonce:
            return
        self.last_nonce = event.nonce
        try:
            self.queue.put_nowait(event)
            self.received += 1
        except queue.Full:
            try:
                self.queue.get_nowait()
            except queue.Empty:
                pass
            self.queue.put_nowait(event)

    def get(self, timeout: float = 1.0) -> TopicEvent | None:
        try:
            return self.queue.get(timeout=timeout) if timeout > 0 else self.queue.get_nowait()
        except queue.Empty:
            return None


class TopicSyncBackend:
    name = "base"

    def publish(self, event: TopicEvent) -> None:
        raise NotImplementedError

    def poll(self, timeout: float) -> TopicEvent | None:
        raise NotImplementedError

    def close(self) -> None:
        pass


class LocalTopicSync(TopicSyncBackend):
    name = "local"

    def __init__(self, file_path: str | Path | None = None) -> None:
        self.file_path = Path(file_path) if file_path else None
        self.queues: list[queue.Queue[TopicEvent]] = []
        self._lock = threading.Lock()
        self._offset = 0
        self._buffer = b""
        if self.file_path:
            self.file_path.parent.mkdir(parents=True, exist_ok=True)
            self.file_path.touch(exist_ok=True)
            # start at end: old topics from a previous run must not leak in
            self._offset = self.file_path.stat().st_size

    def subscribe(self) -> queue.Queue[TopicEvent]:
        q: "queue.Queue[TopicEvent]" = queue.Queue(maxsize=1024)
        with self._lock:
            self.queues.append(q)
        return q

    def publish(self, event: TopicEvent) -> None:
        with self._lock:
            for q in list(self.queues):
                try:
                    q.put_nowait(event)
                except queue.Full:
                    pass
        if self.file_path:
            with self.file_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")

    def poll(self, timeout: float) -> TopicEvent | None:
        if not self.file_path:
            return None
        deadline = time.time() + timeout
        while time.time() < deadline:
            size = self.file_path.stat().st_size
            if size > self._offset:
                with self.file_path.open("rb") as handle:
                    handle.seek(self._offset)
                    chunk = handle.read()
                    self._offset = handle.tell()
                self._buffer += chunk
                if b"\n" not in self._buffer:
                    time.sleep(0.02)
                    continue
                line, self._buffer = self._buffer.split(b"\n", 1)
                try:
                    return TopicEvent.from_dict(json.loads(line.decode("utf-8")))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
            time.sleep(0.02)
        return None

    def drain_file(self) -> list[TopicEvent]:
        events = []
        while True:
            event = self.poll(0.0)
            if event is None:
                break
            events.append(event)
        return events


# ---------------------------------------------------------------------------
# minimal RESP client
# ---------------------------------------------------------------------------
def _encode_command(args: tuple[Any, ...]) -> bytes:
    out = bytearray(f"*{len(args)}\r\n".encode("ascii"))
    for arg in args:
        raw = arg if isinstance(arg, bytes) else str(arg).encode("utf-8")
        out += f"${len(raw)}\r\n".encode("ascii") + raw + b"\r\n"
    return bytes(out)


def _read_reply(reader) -> Any:
    line = reader.readline()
    if not line:
        raise ConnectionError("redis connection closed")
    prefix, payload = line[:1], line[1:-2]
    if prefix == b"+":
        return payload.decode("utf-8")
    if prefix == b"-":
        raise RuntimeError(payload.decode("utf-8"))
    if prefix == b":":
        return int(payload)
    if prefix == b"$":
        length = int(payload)
        if length == -1:
            return None
        data = reader.read(length)
        reader.read(2)
        return data
    if prefix == b"*":
        count = int(payload)
        if count == -1:
            return None
        return [_read_reply(reader) for _ in range(count)]
    raise ConnectionError(f"unknown RESP prefix {prefix!r}")


class RedisTopicSync(TopicSyncBackend):
    name = "redis"

    def __init__(self, url: str, channel: str) -> None:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("redis", ""):
            raise ValueError(f"unsupported redis url: {url}")
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 6379
        self.db = int((parsed.path or "/0").lstrip("/") or 0)
        self.password = parsed.password
        self.channel = channel
        self._cmd_sock: socket.socket | None = None
        self._cmd_reader = None
        self._lock = threading.Lock()
        self._sub_sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.listeners: list[Callable[[TopicEvent], None]] = []
        self._closed = False

    def start(self) -> None:
        self._cmd_sock = socket.create_connection((self.host, self.port), timeout=3.0)
        self._cmd_sock.settimeout(3.0)
        self._cmd_reader = self._cmd_sock.makefile("rb")
        if self.password:
            self._execute("AUTH", self.password)
        if self.db:
            self._execute("SELECT", self.db)
        self._sub_sock = socket.create_connection((self.host, self.port), timeout=3.0)
        self._sub_sock.settimeout(1.0)
        self._sub_reader = self._sub_sock.makefile("rb")
        if self.password:
            self._sub_sock.sendall(_encode_command(("AUTH", self.password)))
            _read_reply(self._sub_reader)
        if self.db:
            self._sub_sock.sendall(_encode_command(("SELECT", self.db)))
            _read_reply(self._sub_reader)
        self._sub_sock.sendall(_encode_command(("SUBSCRIBE", self.channel)))
        self._thread = threading.Thread(target=self._listen, name="smf-redis-sub", daemon=True)
        self._thread.start()

    def _execute(self, *args: Any) -> Any:
        if self._cmd_sock is None or self._cmd_reader is None:
            raise ConnectionError("redis command connection is not open")
        with self._lock:
            self._cmd_sock.sendall(_encode_command(args))
            return _read_reply(self._cmd_reader)

    def publish(self, event: TopicEvent) -> None:
        self._execute("PUBLISH", self.channel, json.dumps(event.to_dict(), ensure_ascii=False))

    def _listen(self) -> None:
        reader = self._sub_reader
        while not self._stop.is_set():
            try:
                reply = _read_reply(reader)
            except (socket.timeout, TimeoutError):
                continue
            except (OSError, ConnectionError):
                break
            if not isinstance(reply, list) or len(reply) < 3:
                continue
            kind = reply[0]
            if kind == b"message" and reply[1].decode("utf-8") == self.channel:
                try:
                    event = TopicEvent.from_dict(json.loads(reply[2].decode("utf-8")))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                for listener in list(self.listeners):
                    try:
                        listener(event)
                    except Exception:
                        pass

    def poll(self, timeout: float) -> TopicEvent | None:
        return None

    def close(self) -> None:
        self._stop.set()
        for sock in (self._sub_sock, self._cmd_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)


class TopicSyncCenter:
    """Facade used by both ends of the dual-end engine."""

    def __init__(self, config: SMFConfig) -> None:
        self.config = config
        self.subscriptions: list[TopicSubscription] = []
        self.backend: TopicSyncBackend
        self.fallback_reason: str | None = None
        if config.redis_url:
            backend = RedisTopicSync(config.redis_url, config.sync_channel)
            try:
                backend.start()
                backend.listeners.append(self._dispatch)
                self.backend = backend
            except (OSError, ValueError, RuntimeError, ConnectionError) as exc:
                self.fallback_reason = str(exc)
                self.backend = LocalTopicSync(self._topic_file())
        else:
            self.backend = LocalTopicSync(self._topic_file())

    def _topic_file(self) -> Path:
        return self.config.runtime_path / "topics.jsonl"

    def _dispatch(self, event: TopicEvent) -> None:
        for sub in list(self.subscriptions):
            sub.put(event)

    def subscribe(self, name: str) -> TopicSubscription:
        sub = TopicSubscription(name)
        self.subscriptions.append(sub)
        return sub

    def publish(self, event: TopicEvent) -> TopicEvent:
        self.backend.publish(event)
        # Immediate local fan-out makes the in-process demo deterministic;
        # the Redis listener still delivers to other processes, and duplicate
        # echoes are filtered by TopicSubscription.last_nonce.
        self._dispatch(event)
        return event

    def poll(self, timeout: float = 1.0) -> TopicEvent | None:
        return self.backend.poll(timeout)

    def close(self) -> None:
        self.backend.close()

    def info(self) -> dict[str, Any]:
        return {
            "backend": self.backend.name,
            "channel": self.config.sync_channel,
            "redis_url": bool(self.config.redis_url),
            "fallback_reason": self.fallback_reason,
            "subscribers": [s.name for s in self.subscriptions],
        }
