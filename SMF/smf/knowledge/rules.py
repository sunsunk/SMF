"""Dependency rule base.

Each rule exposes six attributes: ``ID``, ``Scope``, ``Type``, ``Object``,
``Rule`` and ``Version``.  A machine-evaluable ``when`` / ``expect`` pair is
attached so the seed generator, the mutators and the test oracle can all query
the same object.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from smf.config import DATA_DIR
from smf.model import Packet


ALL_VERSIONS = ["v3.1.1", "v5.0"]


def _rule(
    rid: int,
    scope: str,
    rtype: str,
    obj: str,
    packet: str | None,
    versions: list[str],
    expression: str,
    *,
    when: dict[str, Any] | None = None,
    expect: dict[str, Any] | None = None,
    min_value: int | None = None,
    max_value: int | None = None,
    enum: list[Any] | None = None,
    pattern: str | None = None,
    min_len: int | None = None,
    max_len: int | None = None,
    severity: str = "error",
    description: str = "",
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": rid,
        "scope": scope,
        "type": rtype,
        "object": obj,
        "packet": packet,
        "versions": versions,
        "rule": expression,
        "severity": severity,
    }
    if when is not None:
        data["when"] = when
    if expect is not None:
        data["expect"] = expect
    if min_value is not None:
        data["min"] = min_value
    if max_value is not None:
        data["max"] = max_value
    if enum is not None:
        data["enum"] = enum
    if pattern is not None:
        data["pattern"] = pattern
    if min_len is not None:
        data["min_len"] = min_len
    if max_len is not None:
        data["max_len"] = max_len
    if description:
        data["description"] = description
    return data


PACKET_RULES: list[dict[str, Any]] = [
    _rule(
        1, "packet", "field_existence", "Password", "CONNECT", ALL_VERSIONS,
        "CONNECT.PasswordFlag == 1 <-> CONNECT.Password present",
        when={"field": "PasswordFlag", "op": "==", "value": 1},
        expect={"field": "Password", "state": "present"},
        description="密码字段存在性由 PasswordFlag 决定",
    ),
    _rule(
        2, "packet", "value_constraint", "SubscriptionIdentifier", "SUBSCRIBE", ["v5.0"],
        "1 <= SubscriptionIdentifier <= 268435455",
        min_value=1, max_value=268435455,
        description="订阅标识符取值约束",
    ),
    _rule(
        3, "packet", "data_representation", "PacketType|Flags", None, ALL_VERSIONS,
        "PacketType(4 bits) | Flags(4 bits)",
        severity="warning",
        description="固定报头首字节的编码规范",
    ),
    _rule(
        6, "packet", "field_existence", "WillTopic", "CONNECT", ALL_VERSIONS,
        "CONNECT.WillFlag == 1 <-> CONNECT.WillTopic present",
        when={"field": "WillFlag", "op": "==", "value": 1},
        expect={"field": "WillTopic", "state": "present"},
        description="遗嘱主题存在性",
    ),
    _rule(
        7, "packet", "field_existence", "WillPayload", "CONNECT", ALL_VERSIONS,
        "CONNECT.WillFlag == 1 <-> CONNECT.WillPayload present",
        when={"field": "WillFlag", "op": "==", "value": 1},
        expect={"field": "WillPayload", "state": "present"},
        description="遗嘱消息存在性",
    ),
    _rule(
        8, "packet", "field_existence", "WillProperties", "CONNECT", ["v5.0"],
        "CONNECT.WillFlag == 1 <-> CONNECT.WillProperties present",
        when={"field": "WillFlag", "op": "==", "value": 1},
        expect={"field": "WillProperties", "state": "present"},
        description="v5.0 遗嘱属性存在性",
    ),
    _rule(
        9, "packet", "field_existence", "UserName", "CONNECT", ALL_VERSIONS,
        "CONNECT.UserNameFlag == 1 <-> CONNECT.UserName present",
        when={"field": "UserNameFlag", "op": "==", "value": 1},
        expect={"field": "UserName", "state": "present"},
        description="用户名字段存在性",
    ),
    _rule(
        10, "packet", "value_constraint", "WillQoS", "CONNECT", ALL_VERSIONS,
        "WillFlag == 1 -> 0 <= WillQoS <= 2",
        when={"field": "WillFlag", "op": "==", "value": 1},
        min_value=0, max_value=2,
        description="遗嘱 QoS 取值约束",
    ),
    _rule(
        11, "packet", "value_constraint", "QoS", "PUBLISH", ALL_VERSIONS,
        "0 <= PUBLISH.QoS <= 2",
        min_value=0, max_value=2,
        description="PUBLISH QoS 仅可取 0/1/2",
    ),
    _rule(
        12, "packet", "value_constraint", "KeepAlive", "CONNECT", ALL_VERSIONS,
        "0 <= KeepAlive <= 65535",
        min_value=0, max_value=65535,
    ),
    _rule(
        13, "packet", "value_constraint", "TopicAlias", "PUBLISH", ["v5.0"],
        "1 <= TopicAlias <= 65535",
        min_value=1, max_value=65535,
    ),
    _rule(
        14, "packet", "value_constraint", "ReceiveMaximum", "CONNECT", ["v5.0"],
        "1 <= ReceiveMaximum <= 65535",
        min_value=1, max_value=65535,
    ),
    _rule(
        15, "packet", "data_representation", "ConnectFlags", "CONNECT", ALL_VERSIONS,
        "ConnectFlags = UserName|Password|WillRetain|WillQoS|WillFlag|CleanStart|Reserved",
        severity="warning",
        description="连接标志位编码规范",
    ),
    _rule(
        16, "packet", "value_constraint", "ProtocolVersion", "CONNECT", ALL_VERSIONS,
        "ProtocolVersion in {4, 5}",
        enum=[4, 5],
    ),
    _rule(
        17, "packet", "data_representation", "RemainingLength", None, ALL_VERSIONS,
        "RemainingLength = VBI(len(VariableHeader) + len(Payload))",
        max_value=268435455,
        severity="warning",
    ),
    _rule(
        18, "packet", "value_constraint", "ProtocolName", "CONNECT", ALL_VERSIONS,
        "ProtocolName == 'MQTT'",
        enum=["MQTT"],
    ),
    _rule(
        19, "packet", "value_constraint", "DUP", "PUBLISH", ALL_VERSIONS,
        "PUBLISH.QoS == 0 -> PUBLISH.DUP == 0",
        when={"field": "QoS", "op": "==", "value": 0},
        enum=[0],
    ),
    _rule(
        20, "packet", "value_constraint", "TopicName", "PUBLISH", ALL_VERSIONS,
        "PUBLISH.TopicName must not contain '+' or '#'",
        pattern=r"^[^+#]*$",
        min_len=1,
        description="发布主题不得包含通配符",
    ),
    _rule(
        21, "packet", "value_constraint", "TopicName", "PUBLISH", ALL_VERSIONS,
        "len(PUBLISH.TopicName) >= 1",
        min_len=1,
    ),
    _rule(
        22, "packet", "value_constraint", "TopicFilter", "SUBSCRIBE", ALL_VERSIONS,
        "each SUBSCRIBE.TopicFilter non-empty",
        min_len=1,
    ),
    _rule(
        23, "packet", "value_constraint", "SubscriptionOptions.QoS", "SUBSCRIBE", ALL_VERSIONS,
        "0 <= SubscriptionOptions.QoS <= 2",
        min_value=0, max_value=2,
    ),
    _rule(
        24, "packet", "value_constraint", "TopicFilters", "UNSUBSCRIBE", ALL_VERSIONS,
        "UNSUBSCRIBE payload contains >= 1 topic filter",
        min_len=1,
    ),
    _rule(
        25, "packet", "value_constraint", "PacketIdentifier", None, ALL_VERSIONS,
        "PacketIdentifier != 0",
        min_value=1,
    ),
    _rule(
        26, "packet", "value_constraint", "PacketIdentifier", None, ALL_VERSIONS,
        "PacketIdentifier <= 65535",
        max_value=65535,
    ),
    _rule(
        27, "packet", "data_representation", "UTF-8 String", None, ALL_VERSIONS,
        "UTF-8 strings must not contain U+0000",
        pattern=r"^[^\x00]*$",
        severity="warning",
    ),
    _rule(
        28, "packet", "data_representation", "Property Length", None, ["v5.0"],
        "property length equals encoded property bytes",
        severity="warning",
    ),
    _rule(
        29, "packet", "value_constraint", "Reserved", "CONNECT", ALL_VERSIONS,
        "CONNECT.Reserved == 0",
        enum=[0],
    ),
    _rule(
        30, "packet", "field_existence", "WillRetain", "CONNECT", ALL_VERSIONS,
        "CONNECT.WillFlag == 0 -> WillRetain == 0",
        when={"field": "WillFlag", "op": "==", "value": 0},
        expect={"field": "WillRetain", "state": "absent_or_zero"},
    ),
    _rule(
        31, "packet", "field_existence", "PasswordFlag", "CONNECT", ["v3.1.1"],
        "v3.1.1: PasswordFlag == 1 -> UserNameFlag == 1",
        when={"field": "PasswordFlag", "op": "==", "value": 1},
        expect={"field": "UserNameFlag", "state": "equals", "value": 1},
    ),
    _rule(
        32, "packet", "value_constraint", "MaximumPacketSize", "CONNECT", ["v5.0"],
        "MaximumPacketSize > 0",
        min_value=1,
    ),
    _rule(
        33, "packet", "data_representation", "SubscriptionIdentifier", None, ["v5.0"],
        "SubscriptionIdentifier only in SUBSCRIBE/PUBLISH",
        severity="warning",
    ),
    _rule(
        34, "packet", "data_representation", "SUBSCRIBE.Flags", "SUBSCRIBE", ALL_VERSIONS,
        "SUBSCRIBE fixed header flags == 0b0010",
        severity="warning",
    ),
    _rule(
        35, "packet", "data_representation", "UNSUBSCRIBE.Flags", "UNSUBSCRIBE", ALL_VERSIONS,
        "UNSUBSCRIBE fixed header flags == 0b0010",
        severity="warning",
    ),
    _rule(
        36, "packet", "data_representation", "PUBREL.Flags", "PUBREL", ALL_VERSIONS,
        "PUBREL fixed header flags == 0b0010",
        severity="warning",
    ),
    _rule(
        37, "packet", "data_representation", "DISCONNECT.Payload", "DISCONNECT", ["v3.1.1"],
        "MQTT v3.1.1 DISCONNECT has no payload",
        severity="warning",
    ),
    _rule(
        38, "packet", "data_representation", "PINGREQ.Payload", "PINGREQ", ALL_VERSIONS,
        "PINGREQ has no payload",
        severity="warning",
    ),
    _rule(
        39, "packet", "data_representation", "PINGRESP.Payload", "PINGRESP", ALL_VERSIONS,
        "PINGRESP has no payload",
        severity="warning",
    ),
    _rule(
        40, "packet", "data_representation", "AUTH", "AUTH", ["v5.0"],
        "AUTH only exists in MQTT v5.0",
        severity="warning",
    ),
    _rule(
        41, "packet", "data_representation", "CONNACK direction", "CONNACK", ALL_VERSIONS,
        "CONNACK is server-to-client only",
        severity="warning",
    ),
    _rule(
        42, "packet", "value_constraint", "ReasonCode", None, ALL_VERSIONS,
        "ReasonCode must belong to the packet-specific set",
        enum=[0, 1, 2, 3, 4, 5, 0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x80, 0x81,
              0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C,
              0x8D, 0x8E, 0x8F, 0x90, 0x91, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
              0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2],
        severity="warning",
    ),
    _rule(
        43, "packet", "value_constraint", "ResponseTopic", "PUBLISH", ["v5.0"],
        "ResponseTopic must not contain wildcards",
        pattern=r"^[^+#]*$",
    ),
    _rule(
        44, "packet", "field_existence", "ResponseTopic", "PUBLISH", ["v5.0"],
        "CorrelationData present -> ResponseTopic present",
        when={"field": "CorrelationData", "op": "exists", "value": True},
        expect={"field": "ResponseTopic", "state": "present"},
    ),
    _rule(
        45, "packet", "field_existence", "AuthenticationMethod", "CONNECT", ["v5.0"],
        "AuthenticationData present -> AuthenticationMethod present",
        when={"field": "AuthenticationData", "op": "exists", "value": True},
        expect={"field": "AuthenticationMethod", "state": "present"},
    ),
    _rule(
        46, "packet", "value_constraint", "SubscriptionIdentifier", "PUBLISH", ["v5.0"],
        "SubscriptionIdentifier >= 1",
        min_value=1,
    ),
    _rule(
        47, "packet", "value_constraint", "MaximumPacketSize", "CONNECT", ["v5.0"],
        "MaximumPacketSize <= 0xFFFFFFFF",
        max_value=0xFFFFFFFF,
    ),
    _rule(
        48, "packet", "value_constraint", "SessionExpiryInterval", "CONNECT", ["v5.0"],
        "SessionExpiryInterval <= 0xFFFFFFFF",
        max_value=0xFFFFFFFF,
    ),
    _rule(
        49, "packet", "value_constraint", "PayloadFormatIndicator", "PUBLISH", ["v5.0"],
        "PayloadFormatIndicator in {0,1}",
        enum=[0, 1],
    ),
    _rule(
        50, "packet", "value_constraint", "MessageExpiryInterval", "PUBLISH", ["v5.0"],
        "MessageExpiryInterval <= 0xFFFFFFFF",
        max_value=0xFFFFFFFF,
    ),
    _rule(
        51, "packet", "value_constraint", "SharedSubscription", "SUBSCRIBE", ["v5.0"],
        "shared subscription must be $share/{group}/{filter}",
        pattern=r"^\$share/[^/+#]+/.+$",
        severity="warning",
    ),
    _rule(
        52, "packet", "value_constraint", "ClientID", "CONNECT", ALL_VERSIONS,
        "len(ClientID) <= 65535",
        max_len=65535,
    ),
]

SESSION_RULES: list[dict[str, Any]] = [
    _rule(
        4, "session", "order", "PUBLISH", "PUBLISH", ALL_VERSIONS,
        "CONNECT must precede PUBLISH",
        expect={"after": ["CONNECT"]},
    ),
    _rule(
        5, "session", "resource", "PacketIdentifier", "PUBLISH", ALL_VERSIONS,
        "PUBLISH.QoS > 0 -> PacketIdentifier present and non-zero",
        when={"field": "QoS", "op": ">", "value": 0},
        expect={"field": "PacketIdentifier", "state": "present_nonzero"},
    ),
    _rule(
        53, "session", "order", "CONNECT", "CONNECT", ALL_VERSIONS,
        "CONNECT is the first packet of a session",
        expect={"first": True},
    ),
    _rule(
        54, "session", "order", "SUBSCRIBE", "SUBSCRIBE", ALL_VERSIONS,
        "CONNECT must precede SUBSCRIBE",
        expect={"after": ["CONNECT"]},
    ),
    _rule(
        55, "session", "order", "PUBACK", "PUBACK", ALL_VERSIONS,
        "PUBACK must follow a QoS 1 PUBLISH",
        expect={"after": ["PUBLISH"]},
    ),
    _rule(
        56, "session", "order", "PUBREC", "PUBREC", ALL_VERSIONS,
        "PUBREC must follow a QoS 2 PUBLISH",
        expect={"after": ["PUBLISH"]},
    ),
    _rule(
        57, "session", "order", "PUBREL", "PUBREL", ALL_VERSIONS,
        "PUBREL must follow PUBREC",
        expect={"after": ["PUBREC"]},
    ),
    _rule(
        58, "session", "order", "PUBCOMP", "PUBCOMP", ALL_VERSIONS,
        "PUBCOMP must follow PUBREL",
        expect={"after": ["PUBREL"]},
    ),
    _rule(
        59, "session", "order", "DISCONNECT", "DISCONNECT", ALL_VERSIONS,
        "DISCONNECT is the last packet of a session",
        expect={"last": True},
    ),
    _rule(
        60, "session", "order", "CONNECT", "CONNECT", ALL_VERSIONS,
        "a session must contain exactly one CONNECT",
        expect={"max_occurrences": 1},
    ),
    _rule(
        61, "session", "resource", "PacketIdentifier", "PUBLISH", ALL_VERSIONS,
        "PacketIdentifier must be unique among in-flight PUBLISH packets",
        expect={"unique": True},
    ),
    _rule(
        62, "session", "order", "PINGREQ", "PINGREQ", ALL_VERSIONS,
        "CONNECT must precede PINGREQ",
        expect={"after": ["CONNECT"]},
    ),
    _rule(
        63, "session", "order", "DISCONNECT", "DISCONNECT", ALL_VERSIONS,
        "DISCONNECT must appear at most once",
        expect={"max_occurrences": 1},
    ),
]

BUILTIN_RULES: list[dict[str, Any]] = PACKET_RULES + SESSION_RULES

# Keep the shipped rule count stable.
assert len(BUILTIN_RULES) == 63, f"expected 63 rules, got {len(BUILTIN_RULES)}"
assert len({r["id"] for r in BUILTIN_RULES}) == 63


def export_rules(path: str | Path | None = None) -> Path:
    target = Path(path) if path else DATA_DIR / "rules.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(BUILTIN_RULES, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


# ---------------------------------------------------------------------------
# evaluation helpers
# ---------------------------------------------------------------------------
_ALIASES = {
    "packettype": "packet_type",
    "packetidentifier": "packet_id",
    "topicname": "topic",
    "topic": "topic",
    "topicfilter": "filter",
    "clientid": "client_id",
    "keepalive": "keep_alive",
    "usernameflag": "username_flag",
    "passwordflag": "password_flag",
    "willflag": "will_flag",
    "willqos": "will_qos",
    "willretain": "will_retain",
    "cleanstart": "clean_start",
    "protocolname": "protocol_name",
    "protocolversion": "protocol_level",
    "qos": "qos",
    "dup": "dup",
    "retain": "retain",
    "reasoncode": "reason_code",
    "sessionpresent": "session_present",
    "maximumpacketsize": "MaximumPacketSize",
    "sessionexpiryinterval": "SessionExpiryInterval",
    "receiveMaximum".lower(): "ReceiveMaximum",
}


def normalize_name(name: str) -> str:
    return name.replace("_", "").replace(" ", "").replace("-", "").lower()


def _norm_key(key: str) -> str:
    return normalize_name(key)


def packet_properties(packet: Packet) -> dict[str, Any]:
    props = packet.fields.get("properties") or {}
    return props if isinstance(props, dict) else {}


def has_value(packet: Packet, name: str) -> bool:
    """Field presence helper used by existence rules."""
    normalized = normalize_name(name)
    fields = packet.fields
    for key in fields:
        if _norm_key(key) == normalized and fields[key] is not None:
            return True
    for key, value in packet_properties(packet).items():
        if _norm_key(key) == normalized and value is not None:
            return True
    # derived/computed names
    if normalized == "packetidentifier":
        return fields.get("packet_id") is not None
    if normalized == "topicname":
        return "topic" in fields and fields.get("topic") is not None
    if normalized == "clientid":
        return "client_id" in fields and fields.get("client_id") is not None
    if normalized in ("willtopic", "willpayload"):
        return fields.get(name, fields.get(normalized)) is not None
    if normalized == "willproperties":
        return fields.get("will_properties") is not None
    if normalized == "willretain":
        return bool(fields.get("will_retain", False))
    return False


def get_value(packet: Packet, name: str) -> Any:
    if "." in name:
        head, tail = name.split(".", 1)
        if normalize_name(head) == "properties":
            return packet_properties(packet).get(tail)
        if normalize_name(head) in ("subscriptionoptions", "subscriptions"):
            return None
        return None
    normalized = normalize_name(name)
    for key, value in packet.fields.items():
        if _norm_key(key) == normalized:
            return value
    for key, value in packet_properties(packet).items():
        if _norm_key(key) == normalized:
            return value
    aliases = {
        "packetidentifier": "packet_id",
        "topicname": "topic",
        "clientid": "client_id",
        "keepalive": "keep_alive",
        "protocolversion": "protocol_level",
        "usernameflag": "username_flag",
        "passwordflag": "password_flag",
        "willflag": "will_flag",
        "willqos": "will_qos",
        "willretain": "will_retain",
        "cleanstart": "clean_start",
    }
    if normalized in aliases:
        return packet.fields.get(aliases[normalized])
    return None


def _iter_field_values(packet: Packet, name: str) -> list[Any]:
    """Iterate list-valued fields such as subscriptions or filters."""
    normalized = normalize_name(name)
    if normalized in ("topicfilter", "subscriptions.topicfilter"):
        return [sub.get("filter") for sub in packet.fields.get("subscriptions", [])]
    if normalized in ("subscriptionoptions.qos", "subscriptions.subscriptionoptions.qos"):
        return [sub.get("qos") for sub in packet.fields.get("subscriptions", [])]
    if normalized in ("topicfilters", "filters"):
        return list(packet.fields.get("filters", []))
    value = get_value(packet, name)
    if isinstance(value, list):
        return list(value)
    return [value] if value is not None else []


def _check_when(packet: Packet, when: dict[str, Any] | None) -> bool:
    if not when:
        return True
    if "all" in when:
        return all(_check_when(packet, item) for item in when["all"])
    if "any" in when:
        return any(_check_when(packet, item) for item in when["any"])
    field_name = when.get("field", "")
    op = when.get("op", "==")
    expected = when.get("value")
    if op == "exists":
        return has_value(packet, field_name) == bool(expected if expected is not None else True)
    value = get_value(packet, field_name)
    if op == "==":
        return value == expected
    if op == "!=":
        return value != expected
    if op == ">":
        return value is not None and value > expected
    if op == ">=":
        return value is not None and value >= expected
    if op == "<":
        return value is not None and value < expected
    if op == "<=":
        return value is not None and value <= expected
    if op == "in":
        return value in (expected or [])
    return False


@dataclass
class Violation:
    rule_id: int
    scope: str
    type: str
    object: str
    message: str
    severity: str = "error"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "scope": self.scope,
            "type": self.type,
            "object": self.object,
            "message": self.message,
            "severity": self.severity,
        }


@dataclass
class Rule:
    data: dict[str, Any]

    @property
    def id(self) -> int:
        return int(self.data["id"])

    @property
    def scope(self) -> str:
        return self.data["scope"]

    @property
    def type(self) -> str:
        return self.data["type"]

    @property
    def object(self) -> str:
        return self.data["object"]

    @property
    def packet(self) -> str | None:
        return self.data.get("packet")

    @property
    def versions(self) -> list[str]:
        return list(self.data.get("versions", ALL_VERSIONS))

    def applies(self, packet_type: str | None, version: str) -> bool:
        if version not in self.versions:
            return False
        if self.packet is not None and packet_type is not None and self.packet != packet_type:
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return dict(self.data)


class RuleBase:
    def __init__(self, rules: Iterable[dict[str, Any]] | None = None) -> None:
        raw = list(rules) if rules is not None else BUILTIN_RULES
        self.rules = [Rule(r) for r in raw]
        self.by_id = {r.id: r for r in self.rules}

    @classmethod
    def load(cls, path: str | Path | None = None) -> "RuleBase":
        file = Path(path) if path else DATA_DIR / "rules.json"
        if file.exists():
            try:
                data = json.loads(file.read_text(encoding="utf-8"))
                if data:
                    return cls(data)
            except (OSError, json.JSONDecodeError):
                pass
        return cls(BUILTIN_RULES)

    def for_packet(
        self,
        packet_type: str,
        version: str,
        scope: str | None = None,
        include_warnings: bool = True,
    ) -> list[Rule]:
        result = []
        for rule in self.rules:
            if scope is not None and rule.scope != scope:
                continue
            if rule.scope == "packet" and rule.packet is not None and rule.packet != packet_type:
                continue
            if version not in rule.versions:
                continue
            if not include_warnings and rule.data.get("severity") == "warning":
                continue
            result.append(rule)
        return result

    def get(self, rule_id: int) -> Rule | None:
        return self.by_id.get(rule_id)

    # ------------------------------------------------------------------
    # query helpers used by generator / mutator
    # ------------------------------------------------------------------
    def query_range(self, field_name: str, packet_type: str | None = None) -> tuple[int | None, int | None]:
        normalized = normalize_name(field_name)
        lo: int | None = None
        hi: int | None = None
        for rule in self.rules:
            if rule.type != "value_constraint":
                continue
            if packet_type and rule.packet not in (None, packet_type):
                continue
            if normalize_name(rule.object) != normalized:
                continue
            if "min" in rule.data:
                lo = rule.data["min"] if lo is None else max(lo, rule.data["min"])
            if "max" in rule.data:
                hi = rule.data["max"] if hi is None else min(hi, rule.data["max"])
        return lo, hi

    def query_enum(self, field_name: str, packet_type: str | None = None) -> list[Any] | None:
        normalized = normalize_name(field_name)
        for rule in self.rules:
            if rule.type != "value_constraint" or "enum" not in rule.data:
                continue
            if packet_type and rule.packet not in (None, packet_type):
                continue
            if normalize_name(rule.object) == normalized:
                return list(rule.data["enum"])
        return None

    def dependencies_for(self, field_name: str) -> list[Rule]:
        normalized = normalize_name(field_name)
        result = []
        for rule in self.rules:
            if rule.type != "field_existence":
                continue
            expect = rule.data.get("expect", {})
            if normalize_name(expect.get("field", "")) == normalized:
                result.append(rule)
        return result

    # ------------------------------------------------------------------
    # checks
    # ------------------------------------------------------------------
    def check_packet(
        self,
        packet: Packet,
        *,
        include_warnings: bool = False,
    ) -> list[Violation]:
        violations: list[Violation] = []
        for rule in self.for_packet(packet.packet_type, packet.version):
            if not include_warnings and rule.data.get("severity") == "warning":
                continue
            if rule.type in ("data_representation",):
                continue
            if rule.scope != "packet":
                continue
            v = self._check_packet_rule(packet, rule)
            if v is not None:
                violations.append(v)
        return violations

    def _check_packet_rule(self, packet: Packet, rule: Rule) -> Violation | None:
        data = rule.data
        if not _check_when(packet, data.get("when")):
            return None
        if rule.type == "field_existence":
            expect = data.get("expect", {})
            field_name = expect.get("field", rule.object)
            state = expect.get("state", "present")
            present = has_value(packet, field_name)
            if state == "present" and not present:
                return self._violation(rule, f"required field {field_name} is missing")
            if state == "absent" and present:
                return self._violation(rule, f"field {field_name} must be absent")
            if state == "absent_or_zero":
                value = get_value(packet, field_name)
                if present and value not in (0, None, False):
                    return self._violation(rule, f"field {field_name} must be zero/absent")
            if state == "equals":
                value = get_value(packet, field_name)
                if value != expect.get("value"):
                    return self._violation(rule, f"field {field_name} must equal {expect.get('value')}")
            if state == "present_nonzero":
                value = get_value(packet, field_name)
                if value in (None, 0):
                    return self._violation(rule, f"field {field_name} must be present and non-zero")
        elif rule.type == "value_constraint":
            return self._check_value_constraint(packet, rule)
        elif rule.type == "resource":
            expect = data.get("expect", {})
            if expect.get("field") and expect.get("state") == "present_nonzero":
                value = get_value(packet, expect["field"])
                if value in (None, 0):
                    return self._violation(rule, f"resource field {expect['field']} is missing")
        return None

    def _check_value_constraint(self, packet: Packet, rule: Rule) -> Violation | None:
        data = rule.data
        values = _iter_field_values(packet, rule.object)
        for value in values:
            if value is None:
                continue
            if "min" in data and value < data["min"]:
                return self._violation(rule, f"{rule.object}={value} < min {data['min']}")
            if "max" in data and value > data["max"]:
                return self._violation(rule, f"{rule.object}={value} > max {data['max']}")
            if "enum" in data and value not in data["enum"]:
                return self._violation(rule, f"{rule.object}={value} not in allowed set")
            if "pattern" in data and isinstance(value, str):
                if not re.fullmatch(data["pattern"], value):
                    return self._violation(rule, f"{rule.object}={value!r} violates pattern")
            if "min_len" in data and isinstance(value, (str, bytes)) and len(value) < data["min_len"]:
                return self._violation(rule, f"{rule.object} shorter than {data['min_len']}")
            if "max_len" in data and isinstance(value, (str, bytes)) and len(value) > data["max_len"]:
                return self._violation(rule, f"{rule.object} longer than {data['max_len']}")
        if rule.object == "TopicName" and "topic" in packet.fields:
            topic = str(packet.fields["topic"])
            if "+" in topic or "#" in topic:
                return self._violation(rule, "PUBLISH topic contains a wildcard")
        if rule.object == "TopicFilter" and "subscriptions" in packet.fields:
            for sub in packet.fields["subscriptions"]:
                topic_filter = sub.get("filter", "")
                if not topic_filter:
                    return self._violation(rule, "empty topic filter")
        if rule.object == "SharedSubscription" and "subscriptions" in packet.fields:
            for sub in packet.fields["subscriptions"]:
                topic_filter = sub.get("filter", "")
                if topic_filter.startswith("$share/") and not re.fullmatch(
                    r"^\$share/[^/+#]+/.+$", topic_filter
                ):
                    return self._violation(rule, f"invalid shared subscription {topic_filter!r}")
        return None

    def _violation(self, rule: Rule, message: str) -> Violation:
        return Violation(
            rule_id=rule.id,
            scope=rule.scope,
            type=rule.type,
            object=rule.object,
            message=message,
            severity=rule.data.get("severity", "error"),
        )

    def check_sequence(
        self,
        packets: list[Packet],
        *,
        include_warnings: bool = False,
    ) -> list[Violation]:
        violations: list[Violation] = []
        if not packets:
            return violations
        version = packets[0].version
        types = [p.packet_type for p in packets]
        for rule in self.rules:
            if rule.scope != "session" or version not in rule.versions:
                continue
            if not include_warnings and rule.data.get("severity") == "warning":
                continue
            expect = rule.data.get("expect", {})
            target = rule.packet
            if rule.type == "order" and target:
                indices = [i for i, t in enumerate(types) if t == target]
                if expect.get("first") and indices and indices[0] != 0:
                    violations.append(self._violation(rule, f"{target} is not the first packet"))
                if expect.get("last") and indices and indices[-1] != len(types) - 1:
                    violations.append(self._violation(rule, f"{target} is not the last packet"))
                if "after" in expect:
                    for index in indices:
                        required = [types.index(t) for t in expect["after"] if t in types]
                        if not required or min(required) > index:
                            violations.append(
                                self._violation(rule, f"{target} at index {index} lacks required predecessor {expect['after']}")
                            )
                if "max_occurrences" in expect and len(indices) > expect["max_occurrences"]:
                    violations.append(self._violation(rule, f"{target} appears more than {expect['max_occurrences']} times"))
            elif rule.type == "resource" and expect.get("unique"):
                seen: set[int] = set()
                for packet in packets:
                    if packet.packet_type != "PUBLISH":
                        continue
                    qos = int(packet.fields.get("qos", 0))
                    pid = packet.fields.get("packet_id")
                    if qos > 0:
                        if pid in seen:
                            violations.append(self._violation(rule, f"duplicate PacketIdentifier {pid}"))
                        seen.add(pid)
            elif rule.type == "resource" and expect.get("field"):
                for packet in packets:
                    if target and packet.packet_type != target:
                        continue
                    if not _check_when(packet, rule.data.get("when")):
                        continue
                    value = get_value(packet, expect["field"])
                    if expect.get("state") == "present_nonzero" and value in (None, 0):
                        violations.append(
                            self._violation(rule, f"{expect['field']} missing for {packet.packet_type}")
                        )
        return violations

    def count(self) -> int:
        return len(self.rules)

    def to_json(self, path: str | Path | None = None) -> str:
        text = json.dumps([r.data for r in self.rules], ensure_ascii=False, indent=2)
        if path:
            Path(path).write_text(text, encoding="utf-8")
        return text
