"""Data models shared by the knowledge, seed and engine layers."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any


def _b64(value: bytes | None) -> str | None:
    if value is None:
        return None
    return base64.b64encode(value).decode("ascii")


@dataclass
class Packet:
    """A semantic MQTT control packet.

    ``fields`` keeps the protocol-level view used by the seed generator and the
    mutators; :mod:`smf.mqtt.codec` turns it into bytes.  ``raw_body`` is an
    escape hatch used by property mutation, where deliberately malformed bytes
    must survive encoding.
    """

    packet_type: str
    version: str
    fields: dict[str, Any] = field(default_factory=dict)
    flags: int | None = None
    raw_body: bytes | None = None

    def clone(self) -> "Packet":
        return copy.deepcopy(self)

    def to_bytes(self) -> bytes:
        from smf.mqtt.codec import encode_packet

        return encode_packet(self)

    def hex(self) -> str:
        return self.to_bytes().hex()

    def signature(self) -> str:
        return hashlib.sha1(self.to_bytes()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        def conv(value: Any) -> Any:
            if isinstance(value, bytes):
                return {"__bytes__": base64.b64encode(value).decode("ascii")}
            if isinstance(value, list):
                return [conv(v) for v in value]
            if isinstance(value, dict):
                return {k: conv(v) for k, v in value.items()}
            return value

        return {
            "packet_type": self.packet_type,
            "version": self.version,
            "flags": self.flags,
            "fields": conv(self.fields),
            "raw_body": _b64(self.raw_body),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Packet":
        def conv(value: Any) -> Any:
            if isinstance(value, dict) and "__bytes__" in value:
                return base64.b64decode(value["__bytes__"])
            if isinstance(value, list):
                return [conv(v) for v in value]
            if isinstance(value, dict):
                return {k: conv(v) for k, v in value.items()}
            return value

        return cls(
            packet_type=data["packet_type"],
            version=data["version"],
            fields=conv(data.get("fields", {})),
            flags=data.get("flags"),
            raw_body=base64.b64decode(data["raw_body"]) if data.get("raw_body") else None,
        )


@dataclass
class Seed:
    """An executable corpus item with scheduling metadata."""

    seed_id: str
    packet: Packet
    source: str = "generated"
    score: float = 0.0
    history: list[float] = field(default_factory=list)
    unused_count: int = 0
    created_at: float = field(default_factory=time.time)
    hits: int = 0
    tags: list[str] = field(default_factory=list)

    @classmethod
    def create(cls, packet: Packet, source: str = "generated", **kwargs: Any) -> "Seed":
        return cls(seed_id=uuid.uuid4().hex[:12], packet=packet, source=source, **kwargs)

    @property
    def packet_type(self) -> str:
        return self.packet.packet_type

    @property
    def version(self) -> str:
        return self.packet.version

    def to_dict(self, include_bytes: bool = False) -> dict[str, Any]:
        data = {
            "seed_id": self.seed_id,
            "packet_type": self.packet_type,
            "version": self.version,
            "source": self.source,
            "score": round(self.score, 6),
            "history": [round(x, 6) for x in self.history[-20:]],
            "unused_count": self.unused_count,
            "hits": self.hits,
            "tags": self.tags,
            "fields": self.packet.to_dict()["fields"],
        }
        if include_bytes:
            data["hex"] = self.packet.hex()
        return data


@dataclass
class TopicEvent:
    """A synchronization record broadcast by the topic center."""

    topic_filter: str
    publish_topic: str
    session_id: str
    timestamp: float = field(default_factory=time.time)
    nonce: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    depth: int = 1
    wildcard: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "topic": self.publish_topic,
            "topic_filter": self.topic_filter,
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "nonce": self.nonce,
            "depth": self.depth,
            "wildcard": self.wildcard,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TopicEvent":
        return cls(
            topic_filter=data.get("topic_filter", data.get("topic", "")),
            publish_topic=data.get("topic", ""),
            session_id=data.get("session_id", "smf_session"),
            timestamp=float(data.get("timestamp", time.time())),
            nonce=data.get("nonce", ""),
            depth=int(data.get("depth", 1)),
            wildcard=bool(data.get("wildcard", False)),
        )


@dataclass
class ResourceSnapshot:
    timestamp: float
    pid: int | None
    rss_bytes: int | None
    fd_count: int | None
    cpu_time_s: float | None
    alive: bool
    source: str = "unavailable"

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "pid": self.pid,
            "rss": self.rss_bytes,
            "fd": self.fd_count,
            "cpu_time": self.cpu_time_s,
            "alive": self.alive,
            "source": self.source,
        }


@dataclass
class ResourceDelta:
    mem_bytes: int = 0
    fd: int = 0
    cpu_ratio: float = 0.0
    mem_norm: float = 0.0
    fd_norm: float = 0.0
    cpu_norm: float = 0.0
    score: float = 0.0
    alive: bool = True
    elapsed_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "mem_bytes": self.mem_bytes,
            "fd": self.fd,
            "cpu_ratio": round(self.cpu_ratio, 6),
            "mem_norm": round(self.mem_norm, 6),
            "fd_norm": round(self.fd_norm, 6),
            "cpu_norm": round(self.cpu_norm, 6),
            "score": round(self.score, 6),
            "alive": self.alive,
            "elapsed_s": round(self.elapsed_s, 4),
        }


@dataclass
class ExecutionPlan:
    """One dual-end test round.

    ``subscriber_packets`` and ``publisher_packets`` are executed against two
    independent MQTT connections.  The topic in every PUBLISH/SUBSCRIBE packet
    is rewritten to the synchronized topic just before execution.
    """

    scenario: str                      # publish | subscribe | sequence | violation
    topic: TopicEvent
    subscriber_filters: list[str] = field(default_factory=list)
    subscriber_packets: list[Packet] = field(default_factory=list)
    publisher_packets: list[Packet] = field(default_factory=list)
    connect_subscriber: bool = True
    connect_publisher: bool = True
    primary_seed_id: str | None = None
    subscriber_seed_id: str | None = None
    operator: str = ""
    expected_delivery: bool = False

    def clone(self) -> "ExecutionPlan":
        return copy.deepcopy(self)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "topic": self.topic.to_dict(),
            "subscriber_filters": self.subscriber_filters,
            "subscriber_packets": [p.to_dict() for p in self.subscriber_packets],
            "publisher_packets": [p.to_dict() for p in self.publisher_packets],
            "connect_subscriber": self.connect_subscriber,
            "connect_publisher": self.connect_publisher,
            "primary_seed_id": self.primary_seed_id,
            "subscriber_seed_id": self.subscriber_seed_id,
            "operator": self.operator,
            "expected_delivery": self.expected_delivery,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, default=str)


@dataclass
class ExecutionResult:
    plan: ExecutionPlan
    sent_packets: int = 0
    sent_bytes: int = 0
    responses: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    started_at: float = field(default_factory=time.time)
    elapsed_s: float = 0.0
    delivered: int = 0
    connection_closed: bool = False
    timed_out: bool = False

    def signature(self) -> str:
        parts = [f"{r.get('packet_type')}:{r.get('reason_code')}" for r in self.responses]
        parts.extend(self.errors)
        return hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:12]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.plan.scenario,
            "operator": self.plan.operator,
            "topic": self.plan.topic.to_dict(),
            "sent_packets": self.sent_packets,
            "sent_bytes": self.sent_bytes,
            "responses": self.responses,
            "errors": self.errors,
            "elapsed_s": round(self.elapsed_s, 4),
            "delivered": self.delivered,
            "connection_closed": self.connection_closed,
            "timed_out": self.timed_out,
        }
