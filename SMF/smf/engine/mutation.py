"""Multi-dimensional mutation.

Packet-level operators P1-P3 (boundary injection, dependency-linked mutation,
MQTT v5 property mutation) and sequence-level operators P4-P5 (Markov-guided
transitions, protocol-state violations).  All operators work on semantic
:class:`~smf.model.Packet` objects, so the remaining-length field is always
recomputed by the codec instead of being patched by hand.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any, Callable

from smf.config import SMFConfig
from smf.knowledge.rules import RuleBase
from smf.knowledge.templates import TemplateStore
from smf.model import Packet, Seed, TopicEvent
from smf.seed.generator import SeedGenerator


@dataclass
class MutationResult:
    packet: Packet
    operator: str
    target: str
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"operator": self.operator, "target": self.target, "note": self.note}


@dataclass
class SequenceMutationResult:
    packets: list[Packet]
    operator: str
    note: str = ""
    violation_mode: str = ""


def rewrite_topic(packet: Packet, event: TopicEvent, *, index: int = 0) -> Packet:
    """Bind a synchronized topic to a packet."""
    packet = packet.clone()
    ptype = packet.packet_type
    if ptype == "PUBLISH":
        packet.fields["topic"] = event.publish_topic
    elif ptype == "SUBSCRIBE":
        subs = packet.fields.get("subscriptions") or []
        for i, sub in enumerate(subs):
            if i == index % max(1, len(subs)):
                sub["filter"] = event.topic_filter
            elif not sub.get("filter"):
                sub["filter"] = event.topic_filter
    elif ptype == "UNSUBSCRIBE":
        filters = packet.fields.get("filters") or []
        if filters:
            filters[index % len(filters)] = event.topic_filter
        else:
            packet.fields["filters"] = [event.topic_filter]
    return packet


class PacketMutator:
    def __init__(
        self,
        config: SMFConfig | None = None,
        rules: RuleBase | None = None,
        templates: TemplateStore | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.config = config or SMFConfig()
        self.rules = rules or RuleBase.load()
        self.templates = templates or TemplateStore.load()
        self.rng = rng or random.Random(self.config.random_seed)

    # ------------------------------------------------------------------
    def mutate(self, seed: Seed, operator: str | None = None) -> MutationResult:
        packet = seed.packet.clone()
        operator = operator or self._pick_operator()
        try:
            if operator == "P1_boundary":
                return self._p1_boundary(packet)
            if operator == "P2_dependency":
                return self._p2_dependency(packet)
            if operator == "P3_properties":
                if packet.version != "v5.0":
                    return self._p1_boundary(packet)
                return self._p3_properties(packet)
        except (KeyError, ValueError, IndexError, TypeError) as exc:
            return MutationResult(packet, operator, "", f"mutation fallback: {exc}")
        return MutationResult(packet, operator, "", "unknown operator")

    def _pick_operator(self) -> str:
        names = ["P1_boundary", "P2_dependency", "P3_properties"]
        weights = [self.config.p1_boundary, self.config.p2_dependency, self.config.p3_properties]
        return self.rng.choices(names, weights=weights, k=1)[0]

    # ------------------------------------------------------------------
    # P1: constraint boundary injection
    # ------------------------------------------------------------------
    def _p1_boundary(self, packet: Packet) -> MutationResult:
        candidates = self._boundary_candidates(packet)
        if not candidates:
            return MutationResult(packet, "P1_boundary", "", "no mutable field")
        path, values = self.rng.choice(candidates)
        value = self.rng.choice(values)
        self._set_path(packet, path, value)
        return MutationResult(packet, "P1_boundary", path, f"set {value!r}")

    def _boundary_candidates(self, packet: Packet) -> list[tuple[str, list[Any]]]:
        ptype = packet.packet_type
        common = [
            ("packet_id", [0, 1, 2, 65535]),
            ("reason_code", [0, 0x80, 0xFF]),
        ]
        if ptype == "CONNECT":
            return [
                ("keep_alive", [0, 1, 65535]),
                ("protocol_level", [3, 4, 5, 6]),
                ("client_id", ["", "A" * 255]),
                ("will_qos", [0, 1, 2, 3]),
                ("properties.SessionExpiryInterval", [0, 1, 0xFFFFFFFF]),
                ("properties.ReceiveMaximum", [0, 1, 65535]),
                ("properties.MaximumPacketSize", [0, 1, 0xFFFFFFFF]),
                ("properties.TopicAliasMaximum", [0, 65535]),
            ]
        if ptype == "PUBLISH":
            candidates = [
                ("qos", [0, 1, 2, 3]),
                ("topic", ["", "A" * 512, "a/+/b", "bad/#"]),
                ("payload", [b"", b"A", b"A" * 4096]),
                ("packet_id", [0, 1, 65535]),
                ("properties.TopicAlias", [0, 1, 65535]),
                ("properties.SubscriptionIdentifier", [0, 1, 268435455]),
                ("properties.MessageExpiryInterval", [0, 1, 0xFFFFFFFF]),
                ("properties.PayloadFormatIndicator", [0, 1, 2]),
                ("properties.ContentType", ["", "A" * 256]),
                ("properties.ResponseTopic", ["reply/+/x", "A" * 512]),
            ]
            return candidates
        if ptype == "SUBSCRIBE":
            return [
                ("subscriptions[].qos", [0, 1, 2, 3]),
                ("subscriptions[].filter", ["", "#", "+/+" * 20, "a/#/b"]),
                ("packet_id", [0, 1, 65535]),
                ("properties.SubscriptionIdentifier", [0, 1, 268435455]),
            ]
        if ptype == "UNSUBSCRIBE":
            return [
                ("filters", [[""], ["#"], ["a/#/b"], ["A" * 512]]),
                ("packet_id", [0, 1, 65535]),
            ]
        if ptype in ("PUBACK", "PUBREC", "PUBREL", "PUBCOMP"):
            return common
        if ptype in ("CONNACK",):
            return [("reason_code", [0, 1, 5, 0x80, 0xFF]), ("session_present", [True, False])]
        if ptype in ("SUBACK", "UNSUBACK"):
            return [
                ("reason_codes", [[0x80], [0x00, 0x01, 0x02], [0xFF]]),
                ("packet_id", [0, 1, 65535]),
            ]
        if ptype == "DISCONNECT":
            return [("reason_code", [0, 4, 0x80, 0xA2]), ("properties.SessionExpiryInterval", [0, 0xFFFFFFFF])]
        if ptype == "AUTH":
            return [("reason_code", [0, 0x18, 0x19, 0xFF])]
        return []

    # ------------------------------------------------------------------
    # P2: dependency-linked mutation
    # ------------------------------------------------------------------
    def _p2_dependency(self, packet: Packet) -> MutationResult:
        ptype = packet.packet_type
        if ptype == "CONNECT":
            return self._p2_connect(packet)
        if ptype == "PUBLISH":
            qos = int(packet.fields.get("qos", 0))
            if qos == 0:
                packet.fields["qos"] = self.rng.choice([1, 2])
                packet.fields["packet_id"] = self.rng.randint(1, 65535)
                packet.fields["dup"] = True
                return MutationResult(packet, "P2_dependency", "qos/packet_id", "0 -> QoS>0, packet id added")
            packet.fields["qos"] = 0
            packet.fields.pop("packet_id", None)
            packet.fields["dup"] = False
            return MutationResult(packet, "P2_dependency", "qos/packet_id", "QoS>0 -> 0, packet id removed")
        if ptype == "SUBSCRIBE":
            subs = packet.fields.get("subscriptions", [])
            if subs:
                subs[0]["qos"] = self.rng.choice([0, 1, 2])
                return MutationResult(packet, "P2_dependency", "SubscriptionOptions.QoS", "subscription QoS changed")
        if ptype in ("PUBACK", "PUBREC", "PUBREL", "PUBCOMP"):
            packet.fields["packet_id"] = self.rng.choice([1, 2, 65535])
            return MutationResult(packet, "P2_dependency", "PacketIdentifier", "ack packet id relinked")
        return self._p1_boundary(packet)

    def _p2_connect(self, packet: Packet) -> MutationResult:
        choice = self.rng.choice(["username", "password", "will", "clean"])
        fields = packet.fields
        if choice == "username":
            fields["username_flag"] = not bool(fields.get("username_flag"))
            if fields["username_flag"]:
                fields["username"] = fields.get("username") or "smf"
            else:
                fields.pop("username", None)
                fields["password_flag"] = False
                fields.pop("password", None)
            return MutationResult(packet, "P2_dependency", "UserNameFlag/UserName", "username linkage")
        if choice == "password":
            fields["password_flag"] = not bool(fields.get("password_flag"))
            if fields["password_flag"]:
                fields["username_flag"] = True
                fields["username"] = fields.get("username") or "smf"
                fields["password"] = fields.get("password") or b"pwd"
            else:
                fields.pop("password", None)
            return MutationResult(packet, "P2_dependency", "PasswordFlag/Password", "password linkage")
        if choice == "will":
            fields["will_flag"] = not bool(fields.get("will_flag"))
            if fields["will_flag"]:
                fields["will_topic"] = fields.get("will_topic") or "will/smf"
                fields["will_payload"] = fields.get("will_payload") or b"offline"
                fields["will_qos"] = self.rng.choice([0, 1, 2])
                if packet.version == "v5.0":
                    fields.setdefault("will_properties", {})
            else:
                for key in ("will_topic", "will_payload", "will_properties"):
                    fields.pop(key, None)
                fields["will_qos"] = 0
                fields["will_retain"] = False
            return MutationResult(packet, "P2_dependency", "WillFlag/WillTopic", "will linkage")
        fields["clean_start"] = not bool(fields.get("clean_start", True))
        return MutationResult(packet, "P2_dependency", "CleanStart", "clean start toggled")

    # ------------------------------------------------------------------
    # P3: MQTT v5 property mutation
    # ------------------------------------------------------------------
    def _p3_properties(self, packet: Packet) -> MutationResult:
        props = packet.fields.setdefault("properties", {})
        if not isinstance(props, dict):
            props = {}
            packet.fields["properties"] = props
        mode = self.rng.choices(
            ["duplicate", "forbidden", "boundary", "conflict"],
            weights=[0.30, 0.30, 0.25, 0.15],
        )[0]
        if mode == "duplicate":
            existing = props.get("UserProperty")
            if isinstance(existing, tuple):
                props["UserProperty"] = [existing]
            elif not isinstance(existing, list):
                props["UserProperty"] = []
            props["UserProperty"].append(("smf-key", "smf-value"))
            props["UserProperty"].append(("smf-key", "smf-value"))
            return MutationResult(packet, "P3_properties", "UserProperty", "duplicated user property")
        if mode == "forbidden":
            forbidden = {
                "PUBLISH": "SessionExpiryInterval",
                "SUBSCRIBE": "TopicAlias",
                "CONNECT": "TopicAlias",
                "DISCONNECT": "TopicAlias",
                "PUBACK": "TopicAlias",
            }.get(packet.packet_type, "TopicAlias")
            props[forbidden] = 1
            return MutationResult(packet, "P3_properties", forbidden, "property not allowed by packet type")
        if mode == "boundary":
            if packet.packet_type == "PUBLISH":
                props["SubscriptionIdentifier"] = 268435455
                return MutationResult(packet, "P3_properties", "SubscriptionIdentifier", "maximum value")
            if packet.packet_type == "SUBSCRIBE":
                props["SubscriptionIdentifier"] = 0
                return MutationResult(packet, "P3_properties", "SubscriptionIdentifier", "zero value")
            props["SessionExpiryInterval"] = 0xFFFFFFFF
            return MutationResult(packet, "P3_properties", "SessionExpiryInterval", "maximum value")
        # conflict: alias mapping inconsistent with the long topic
        if packet.packet_type == "PUBLISH":
            props["TopicAlias"] = self.rng.randint(1, 16)
            packet.fields["topic"] = "very/long/topic/that/does/not/match/alias"
            return MutationResult(packet, "P3_properties", "TopicAlias", "alias/topic conflict")
        props["UserProperty"] = [("conflict", "1"), ("conflict", "2")]
        return MutationResult(packet, "P3_properties", "UserProperty", "conflicting properties")

    # ------------------------------------------------------------------
    # path helpers
    # ------------------------------------------------------------------
    def _set_path(self, packet: Packet, path: str, value: Any) -> None:
        if path.startswith("properties."):
            name = path.split(".", 1)[1]
            props = packet.fields.get("properties")
            if not isinstance(props, dict):
                props = {}
                packet.fields["properties"] = props
            props[name] = value
            return
        if path == "subscriptions[].qos":
            subs = packet.fields.get("subscriptions", [])
            if subs:
                subs[self.rng.randrange(len(subs))]["qos"] = value
            return
        if path == "subscriptions[].filter":
            subs = packet.fields.get("subscriptions", [])
            if subs:
                subs[self.rng.randrange(len(subs))]["filter"] = value
            return
        packet.fields[path] = value

    def _get_path(self, packet: Packet, path: str) -> Any:
        if path.startswith("properties."):
            return (packet.fields.get("properties") or {}).get(path.split(".", 1)[1])
        return packet.fields.get(path)


class SequenceMutator:
    """P4/P5 sequence construction on top of the Markov model."""

    def __init__(
        self,
        config: SMFConfig,
        markov,
        generator: SeedGenerator,
        rng: random.Random | None = None,
    ) -> None:
        self.config = config
        self.markov = markov
        self.generator = generator
        self.rng = rng or random.Random(config.random_seed)

    def build(
        self,
        version: str,
        current_state: str = "CONNECTED",
        operator: str | None = None,
        note: str = "",
    ) -> SequenceMutationResult:
        operator = operator or self.rng.choices(
            ["P4_transition", "P5_violation"],
            weights=[self.config.p4_transition, self.config.p5_violation],
            k=1,
        )[0]
        if operator == "P4_transition":
            length = self.rng.randint(1, max(1, self.config.sequence_length))
            transitions = self.markov.sequence(current_state, length)
            packets = [self._packet_for(version, ptype) for _state, ptype in transitions]
            return SequenceMutationResult(
                packets, operator,
                note or "markov sequence: " + " -> ".join(p for _s, p in transitions),
            )
        mode = self.rng.choice(["skip", "reorder", "inject"])
        state, violation = self.markov.violation(current_state, mode)
        if isinstance(violation, list):
            packets = [self._packet_for(version, ptype) for ptype in violation]
            return SequenceMutationResult(packets, operator, note or f"reorder {violation}", mode)
        packet = self._packet_for(version, violation)
        return SequenceMutationResult([packet], operator, note or f"violate {mode}: {violation}", mode)

    def _packet_for(self, version: str, packet_type: str) -> Packet:
        seed = self.generator.instantiate(version, packet_type)
        return seed.packet
