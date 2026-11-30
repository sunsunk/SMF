"""Intelligent seed generator.

The generator walks the JSON structured representation of a control packet,
fills fixed values from the template and generates the remaining fields by
type.  Integer fields occasionally receive boundary values, strings/binary
fields occasionally receive empty or near-limit values, and dependency rules
are queried before a dependent field is emitted.
"""

from __future__ import annotations

import random
import string
from typing import Any

from smf.config import SMFConfig
from smf.knowledge.rules import RuleBase, normalize_name
from smf.knowledge.templates import TemplateStore
from smf.model import Packet, Seed


ALNUM = string.ascii_lowercase + string.digits
TOPIC_CHARS = string.ascii_lowercase + string.digits + "_-"


class SeedGenerator:
    def __init__(
        self,
        config: SMFConfig | None = None,
        templates: TemplateStore | None = None,
        rules: RuleBase | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.config = config or SMFConfig()
        self.templates = templates or TemplateStore.load()
        self.rules = rules or RuleBase.load()
        self.rng = rng or random.Random(self.config.random_seed)

    # ------------------------------------------------------------------
    # public API
    # ------------------------------------------------------------------
    def instantiate(
        self,
        version: str,
        packet_type: str,
        *,
        profile: str | None = None,
    ) -> Seed:
        """Instantiate one JSON template into a seed."""
        packet_type = packet_type.upper()
        template = self.templates.get(version, packet_type)  # validates existence
        packet = Packet(packet_type=packet_type, version=version)
        builder = getattr(self, f"_build_{packet_type.lower()}", None)
        if builder is None:
            raise ValueError(f"no seed builder for {packet_type}")
        packet.fields = builder(version, template, profile)
        # Serialise once: catches length/type errors early and populates cache.
        raw = packet.to_bytes()
        if not raw:
            raise ValueError(f"empty encoding for {packet_type}")
        tags = [f"version:{version}", f"type:{packet_type}"]
        if profile:
            tags.append(f"profile:{profile}")
        if version == "v5.0" and packet.fields.get("properties"):
            tags.append("has_properties")
        if packet_type == "PUBLISH":
            tags.append(f"qos:{packet.fields.get('qos', 0)}")
        seed = Seed.create(packet, source="generated", tags=tags)
        violations = self.rules.check_packet(packet)
        if violations:
            seed.tags.append("rule_warning")
            seed.tags.extend(f"rule:{v.rule_id}" for v in violations[:3])
        return seed

    def generate(
        self,
        version: str,
        packet_type: str,
        count: int | None = None,
        *,
        validate: bool = True,
        unique: bool = True,
    ) -> list[Seed]:
        count = count or self.config.seeds_per_packet
        seeds: list[Seed] = []
        seen: set[str] = set()
        attempts = 0
        while len(seeds) < count and attempts < count * 30:
            attempts += 1
            seed = self.instantiate(version, packet_type)
            if validate:
                violations = self.rules.check_packet(seed.packet)
                if any(v.severity == "error" for v in violations):
                    continue
            signature = seed.packet.signature()
            if unique and signature in seen:
                continue
            seen.add(signature)
            seeds.append(seed)
        if not seeds:  # fall back to whatever can be generated
            seeds = [self.instantiate(version, packet_type) for _ in range(count)]
        return seeds

    def generate_corpus(
        self,
        version: str,
        count_per_packet: int | None = None,
        packet_types: list[str] | None = None,
    ) -> list[Seed]:
        types = packet_types or [
            "CONNECT", "PUBLISH", "SUBSCRIBE", "UNSUBSCRIBE",
            "PUBACK", "PUBREC", "PUBREL", "PUBCOMP",
            "CONNACK", "SUBACK", "UNSUBACK", "PINGREQ", "PINGRESP",
            "DISCONNECT",
        ]
        if version == "v5.0":
            types.append("AUTH")
        corpus: list[Seed] = []
        for ptype in types:
            try:
                corpus.extend(self.generate(version, ptype, count_per_packet))
            except (KeyError, ValueError):
                continue
        return corpus

    # ------------------------------------------------------------------
    # generic field generators
    # ------------------------------------------------------------------
    def _int(self, lo: int, hi: int) -> int:
        if hi < lo:
            lo, hi = hi, lo
        if self.rng.random() < self.config.boundary_prob:
            candidates = [lo, hi, 0, 1, 255, 256, 65535]
            valid = [v for v in candidates if lo <= v <= hi]
            if valid:
                return self.rng.choice(valid)
        return self.rng.randint(lo, hi)

    def _string(self, min_len: int = 0, max_len: int = 32) -> str:
        if self.rng.random() < self.config.boundary_prob:
            if self.rng.random() < 0.5:
                return ""
            max_len = max(max_len, min_len)
            return "".join(self.rng.choice(ALNUM) for _ in range(max_len))
        length = self.rng.randint(min_len, max(0, max_len))
        return "".join(self.rng.choice(ALNUM) for _ in range(length))

    def _binary(self, min_len: int = 0, max_len: int = 64) -> bytes:
        if self.rng.random() < self.config.boundary_prob:
            if self.rng.random() < 0.5:
                return b""
            max_len = max(max_len, min_len)
            return bytes(self.rng.getrandbits(8) for _ in range(max_len))
        length = self.rng.randint(min_len, max(0, max_len))
        return bytes(self.rng.getrandbits(8) for _ in range(length))

    def _payload(self) -> bytes:
        choice = self.rng.random()
        if choice < 0.08:
            return b""
        if choice < 0.15:
            return b"A" * 1024
        if choice < 0.18:
            return bytes(self.rng.getrandbits(8) for _ in range(4096))
        return self._binary(1, 96)

    def _topic_level(self) -> str:
        choice = self.rng.random()
        if choice < 0.05:
            return ""
        if choice < 0.10:
            return "temp" if self.rng.random() < 0.5 else "room1"
        if choice < 0.13:
            return "A" * self.rng.choice([32, 128, 255])
        if choice < 0.16:
            return "设备" + str(self.rng.randint(1, 99))
        return "".join(self.rng.choice(TOPIC_CHARS) for _ in range(self.rng.randint(1, 10)))

    def _topic(self) -> str:
        depth = self.rng.randint(1, 5)
        levels = [self._topic_level() for _ in range(depth)]
        topic = "/".join(levels)
        if self.rng.random() < 0.08:
            topic = "/" + topic
        if self.rng.random() < 0.05:
            topic = "$SYS/" + topic
        return topic or "smf/default"

    def _filter(self) -> str:
        choice = self.rng.random()
        depth = self.rng.randint(1, 5)
        levels = []
        for i in range(depth):
            r = self.rng.random()
            if r < self.config.topic_p_sharp:
                levels.append("#")
                break
            if r < self.config.topic_p_sharp + self.config.topic_p_plus:
                levels.append("+")
            else:
                levels.append(self._topic_level())
        topic_filter = "/".join(levels) or "smf/#"
        if choice < 0.08:
            topic_filter = "$share/group" + str(self.rng.randint(1, 5)) + "/" + (topic_filter or "#")
        if choice > 0.96:
            topic_filter = "/".join(["+"] * 8)  # wildcard-abuse edge case
        return topic_filter

    # ------------------------------------------------------------------
    # property generation
    # ------------------------------------------------------------------
    def _property_value(self, name: str, version: str) -> Any:
        if name == "SessionExpiryInterval":
            return self._int(0, 0xFFFFFFFF if self.rng.random() < 0.05 else 3600)
        if name == "ReceiveMaximum":
            return self._int(1, 65535 if self.rng.random() < 0.05 else 100)
        if name == "MaximumPacketSize":
            return self._int(1, 0xFFFFFFFF if self.rng.random() < 0.05 else 1024 * 1024)
        if name == "TopicAliasMaximum":
            return self._int(0, 65535 if self.rng.random() < 0.05 else 32)
        if name == "TopicAlias":
            return self._int(1, 65535 if self.rng.random() < 0.05 else 16)
        if name == "PayloadFormatIndicator":
            return self.rng.choice([0, 1])
        if name in ("RequestResponseInformation", "RequestProblemInformation"):
            return self.rng.choice([0, 1])
        if name in ("MaximumQoS", "RetainAvailable", "WildcardSubscriptionAvailable",
                    "SubscriptionIdentifierAvailable", "SharedSubscriptionAvailable"):
            return self.rng.choice([0, 1])
        if name == "MessageExpiryInterval":
            return self._int(0, 0xFFFFFFFF if self.rng.random() < 0.05 else 3600)
        if name == "SubscriptionIdentifier":
            return self._int(1, 268435455 if self.rng.random() < 0.05 else 100)
        if name in ("ContentType", "ResponseTopic", "ReasonString", "ServerReference",
                    "ResponseInformation", "AssignedClientIdentifier"):
            if name == "ResponseTopic":
                return "reply/" + self._topic()
            return self._string(0, 32)
        if name in ("CorrelationData", "AuthenticationData"):
            return self._binary(0, 32)
        if name == "AuthenticationMethod":
            return self.rng.choice(["SCRAM-SHA-1", "PLAIN", "smf-auth"])
        if name == "UserProperty":
            return (self._string(1, 8), self._string(0, 16))
        if name == "WillDelayInterval":
            return self._int(0, 3600)
        return self._string(0, 16)

    def _properties(self, packet_type: str, version: str, *, max_items: int = 3) -> dict[str, Any]:
        if version != "v5.0":
            return {}
        from smf.mqtt.codec import ALLOWED_PROPERTIES

        allowed = sorted(ALLOWED_PROPERTIES.get(packet_type, set()))
        if not allowed:
            return {}
        count = self.rng.randint(0, min(max_items, len(allowed)))
        chosen = self.rng.sample(allowed, count)
        props: dict[str, Any] = {}
        for name in chosen:
            if name == "UserProperty":
                props[name] = [self._property_value(name, version) for _ in range(self.rng.randint(1, 2))]
            else:
                props[name] = self._property_value(name, version)
        return props

    # ------------------------------------------------------------------
    # per-packet builders
    # ------------------------------------------------------------------
    def _build_connect(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        clean_start = self.rng.random() < 0.85
        will_flag = self.rng.random() < 0.30
        username_flag = self.rng.random() < 0.55
        # MQTT 3.1.1 forbids PasswordFlag without UserNameFlag; keep both
        # versions consistent to stay valid.
        password_flag = username_flag and self.rng.random() < 0.45
        fields: dict[str, Any] = {
            "protocol_name": "MQTT",
            "protocol_level": 5 if version == "v5.0" else 4,
            "clean_start": clean_start,
            "will_flag": will_flag,
            "will_qos": self._int(0, 2) if will_flag else 0,
            "will_retain": self.rng.random() < 0.3 if will_flag else False,
            "username_flag": username_flag,
            "password_flag": password_flag,
            "keep_alive": self._int(0, 65535),
            "client_id": self._string(0, 24) if clean_start else self._string(1, 24),
        }
        if username_flag:
            fields["username"] = self._string(0, 24)
        if password_flag:
            fields["password"] = self._binary(0, 24)
        if will_flag:
            fields["will_topic"] = "will/" + self._topic()
            fields["will_payload"] = self._binary(0, 48)
            if version == "v5.0":
                fields["will_properties"] = self._properties("CONNECT", version, max_items=2)
        if version == "v5.0":
            fields["properties"] = self._properties("CONNECT", version)
        return fields

    def _build_connack(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        return {
            "session_present": self.rng.random() < 0.25,
            "reason_code": self.rng.choice([0, 0, 0, 1, 2, 3, 4, 5, 0x80, 0x87, 0x89, 0x95, 0x97]),
            "properties": self._properties("CONNACK", version),
        }

    def _build_publish(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        qos = self.rng.choices([0, 1, 2], weights=[0.45, 0.40, 0.15])[0]
        fields: dict[str, Any] = {
            "topic": self._topic(),
            "qos": qos,
            "dup": False if qos == 0 else (self.rng.random() < 0.1),
            "retain": self.rng.random() < 0.12,
            "payload": self._payload(),
        }
        if qos > 0:
            fields["packet_id"] = self._int(1, 65535)
        if version == "v5.0":
            fields["properties"] = self._properties("PUBLISH", version, max_items=4)
        return fields

    def _build_puback(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        return self._build_ack("PUBACK", version, template)

    def _build_pubrec(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        return self._build_ack("PUBREC", version, template)

    def _build_pubrel(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        return self._build_ack("PUBREL", version, template)

    def _build_pubcomp(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        return self._build_ack("PUBCOMP", version, template)

    def _build_ack(self, packet_type: str, version: str, template: dict[str, Any]) -> dict[str, Any]:
        fields: dict[str, Any] = {"packet_id": self._int(1, 65535)}
        if version == "v5.0":
            fields["reason_code"] = self.rng.choice([0, 0, 0, 0x10, 0x11, 0x80, 0x83, 0x87, 0x91, 0x97, 0x99])
            fields["properties"] = self._properties(packet_type, version, max_items=1)
        return fields

    def _build_subscribe(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        count = self.rng.randint(1, 3)
        subscriptions = []
        for _ in range(count):
            sub: dict[str, Any] = {
                "filter": self._filter(),
                "qos": self.rng.choices([0, 1, 2], weights=[0.3, 0.5, 0.2])[0],
            }
            if version == "v5.0":
                sub["no_local"] = self.rng.random() < 0.2
                sub["retain_as_published"] = self.rng.random() < 0.2
                sub["retain_handling"] = self.rng.choice([0, 0, 1, 2])
            subscriptions.append(sub)
        fields: dict[str, Any] = {"packet_id": self._int(1, 65535), "subscriptions": subscriptions}
        if version == "v5.0":
            fields["properties"] = self._properties("SUBSCRIBE", version, max_items=2)
        return fields

    def _build_suback(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        count = self.rng.randint(1, 4)
        codes = [self.rng.choice([0, 1, 2, 0x80, 0x83, 0x87, 0x91, 0x97, 0x9E]) for _ in range(count)]
        fields: dict[str, Any] = {"packet_id": self._int(1, 65535), "reason_codes": codes}
        if version == "v5.0":
            fields["properties"] = self._properties("SUBACK", version, max_items=1)
        return fields

    def _build_unsubscribe(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "packet_id": self._int(1, 65535),
            "filters": [self._filter() for _ in range(self.rng.randint(1, 3))],
        }
        if version == "v5.0":
            fields["properties"] = self._properties("UNSUBSCRIBE", version, max_items=1)
        return fields

    def _build_unsuback(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        fields: dict[str, Any] = {"packet_id": self._int(1, 65535)}
        if version == "v5.0":
            fields["reason_codes"] = [self.rng.choice([0, 0x11, 0x80, 0x83, 0x87, 0x91]) for _ in range(self.rng.randint(1, 3))]
            fields["properties"] = self._properties("UNSUBACK", version, max_items=1)
        return fields

    def _build_pingreq(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        return {}

    def _build_pingresp(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        return {}

    def _build_disconnect(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        if version != "v5.0":
            return {}
        return {
            "reason_code": self.rng.choice([0, 0, 0x04, 0x80, 0x81, 0x8B, 0x8D, 0x8E, 0x90, 0x93, 0x97, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2]),
            "properties": self._properties("DISCONNECT", version, max_items=2),
        }

    def _build_auth(self, version: str, template: dict[str, Any], profile: str | None) -> dict[str, Any]:
        if version != "v5.0":
            raise ValueError("AUTH is v5.0 only")
        props = self._properties("AUTH", version, max_items=2)
        if self.rng.random() < 0.7:
            props.setdefault("AuthenticationMethod", "SCRAM-SHA-1")
            if self.rng.random() < 0.5:
                props["AuthenticationData"] = self._binary(0, 16)
        return {
            "reason_code": self.rng.choice([0, 0x18, 0x19]),
            "properties": props,
        }
