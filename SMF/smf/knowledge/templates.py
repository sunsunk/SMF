"""The JSON structured representations of MQTT control packets.

The templates keep the fixed-header / variable-header / payload hierarchy and
annotate every field with ``type``, ``value`` (fixed value or ``Any``) and
``dependency`` (rule id).  That is the contract consumed by the seed generator
and the mutators.

The default templates are shipped as a deterministic, machine-readable
knowledge base and can be regenerated through an OpenAI-compatible LLM.
"""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

from smf.config import DATA_DIR


def field(
    name: str,
    ftype: str,
    value: Any = "Any",
    *,
    range_: list[int] | None = None,
    enum: list[Any] | None = None,
    dependency: str | list[str] | None = None,
    required: bool = True,
    repeatable: bool = False,
    description: str = "",
    fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "name": name,
        "type": ftype,
        "value": value,
    }
    if range_ is not None:
        data["range"] = range_
    if enum is not None:
        data["enum"] = enum
    if dependency is not None:
        data["dependency"] = dependency
    if not required:
        data["required"] = False
    if repeatable:
        data["repeatable"] = True
    if description:
        data["description"] = description
    if fields:
        data["fields"] = fields
    return data


def _fixed_header(ptype_value: int, flags_value: str, description: str = "") -> dict[str, Any]:
    return {
        "PacketType": field(
            "PacketType", "Bit", f"{ptype_value:04b}", dependency="3",
            description="控制报文类型，固定值",
        ),
        "Flags": field(
            "Flags", "Bit", flags_value, dependency="3",
            description="固定报头标志位",
        ),
        "RemainingLength": field(
            "RemainingLength", "VariableByteInteger", "Any",
            range_=[0, 268435455],
            description="可变报头与有效载荷的总长度，变长编码",
        ),
    }


def _publish_flags() -> dict[str, Any]:
    return {
        "DUP": field("DUP", "Bit", "Any", enum=[0, 1], dependency="19", description="重复投递标志"),
        "QoS": field("QoS", "Bit", "Any", range_=[0, 2], dependency="11", description="服务质量等级"),
        "Retain": field("Retain", "Bit", "Any", enum=[0, 1], description="保留消息标志"),
    }


def _connect_template(version: str) -> dict[str, Any]:
    level = 5 if version == "v5.0" else 4
    vh: dict[str, Any] = {
        "ProtocolName": field("ProtocolName", "UTF-8 String", "MQTT", description="协议名，固定为 MQTT"),
        "ProtocolVersion": field("ProtocolVersion", "Byte", level, description="协议版本号"),
        "ConnectFlags": {
            "name": "ConnectFlags",
            "type": "Bitfield",
            "value": "Any",
            "dependency": "15",
            "description": "连接标志位，决定后续字段的存在性",
            "fields": {
                "UserNameFlag": field("UserNameFlag", "Bit", "Any", dependency="9", enum=[0, 1]),
                "PasswordFlag": field("PasswordFlag", "Bit", "Any", dependency="1", enum=[0, 1]),
                "WillRetain": field("WillRetain", "Bit", "Any", enum=[0, 1]),
                "WillQoS": field("WillQoS", "Bit", "Any", range_=[0, 2], dependency="10"),
                "WillFlag": field("WillFlag", "Bit", "Any", enum=[0, 1]),
                "CleanStart": field("CleanStart", "Bit", "Any", enum=[0, 1]),
                "Reserved": field("Reserved", "Bit", 0, enum=[0]),
            },
        },
        "KeepAlive": field("KeepAlive", "Two Byte Integer", "Any", range_=[0, 65535]),
    }
    payload: dict[str, Any] = {
        "ClientID": field("ClientID", "UTF-8 String", "Any", description="客户端标识"),
        "WillTopic": field(
            "WillTopic", "UTF-8 String", "Any", dependency="6",
            required=False, description="遗嘱主题，WillFlag=1 时存在",
        ),
        "WillPayload": field(
            "WillPayload", "Binary Data", "Any", dependency="7",
            required=False, description="遗嘱消息，WillFlag=1 时存在",
        ),
        "UserName": field(
            "UserName", "UTF-8 String", "Any", dependency="9",
            required=False, description="用户名，UserNameFlag=1 时存在",
        ),
        "Password": field(
            "Password", "Binary Data", "Any", dependency="1",
            required=False, description="密码，PasswordFlag=1 时存在",
        ),
    }
    if version == "v5.0":
        vh["Properties"] = field(
            "Properties", "PropertySet", "Any",
            description="CONNECT 属性集",
            fields={
                "SessionExpiryInterval": field("SessionExpiryInterval", "Four Byte Integer", "Any", range_=[0, 0xFFFFFFFF]),
                "ReceiveMaximum": field("ReceiveMaximum", "Two Byte Integer", "Any", range_=[1, 65535]),
                "MaximumPacketSize": field("MaximumPacketSize", "Four Byte Integer", "Any", range_=[1, 0xFFFFFFFF]),
                "TopicAliasMaximum": field("TopicAliasMaximum", "Two Byte Integer", "Any", range_=[0, 65535]),
                "RequestResponseInformation": field("RequestResponseInformation", "Byte", "Any", enum=[0, 1]),
                "RequestProblemInformation": field("RequestProblemInformation", "Byte", "Any", enum=[0, 1]),
                "UserProperty": field("UserProperty", "UTF-8 String Pair", "Any", repeatable=True),
                "AuthenticationMethod": field("AuthenticationMethod", "UTF-8 String", "Any", required=False),
                "AuthenticationData": field("AuthenticationData", "Binary Data", "Any", required=False),
            },
        )
        payload = {
            "ClientID": payload["ClientID"],
            "WillProperties": field(
                "WillProperties", "PropertySet", "Any", dependency="8", required=False,
                fields={
                    "WillDelayInterval": field("WillDelayInterval", "Four Byte Integer", "Any", range_=[0, 0xFFFFFFFF]),
                    "PayloadFormatIndicator": field("PayloadFormatIndicator", "Byte", "Any", enum=[0, 1]),
                    "MessageExpiryInterval": field("MessageExpiryInterval", "Four Byte Integer", "Any", range_=[0, 0xFFFFFFFF]),
                    "ContentType": field("ContentType", "UTF-8 String", "Any", required=False),
                    "ResponseTopic": field("ResponseTopic", "UTF-8 String", "Any", required=False),
                    "CorrelationData": field("CorrelationData", "Binary Data", "Any", required=False),
                    "UserProperty": field("UserProperty", "UTF-8 String Pair", "Any", repeatable=True),
                },
            ),
            "WillTopic": payload["WillTopic"],
            "WillPayload": payload["WillPayload"],
            "UserName": payload["UserName"],
            "Password": payload["Password"],
        }
    return {
        "packetType": "CONNECT",
        "version": version,
        "controlPacketType": 1,
        "description": "客户端请求连接服务端",
        "FixedHeader": _fixed_header(1, "0000"),
        "VariableHeader": vh,
        "Payload": payload,
    }


def _connack_template(version: str) -> dict[str, Any]:
    vh: dict[str, Any] = {
        "ConnectAcknowledgeFlags": {
            "name": "ConnectAcknowledgeFlags", "type": "Bitfield", "value": "Any",
            "fields": {
                "SessionPresent": field("SessionPresent", "Bit", "Any", enum=[0, 1]),
                "Reserved": field("Reserved", "Bit", 0, enum=[0]),
            },
        },
        "ReasonCode": field("ReasonCode", "Byte", "Any", enum=[0, 1, 2, 3, 4, 5, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8C, 0x90, 0x95, 0x97, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9F]),
    }
    if version == "v5.0":
        vh["Properties"] = field(
            "Properties", "PropertySet", "Any",
            fields={
                "SessionExpiryInterval": field("SessionExpiryInterval", "Four Byte Integer", "Any", range_=[0, 0xFFFFFFFF]),
                "ReceiveMaximum": field("ReceiveMaximum", "Two Byte Integer", "Any", range_=[1, 65535]),
                "MaximumQoS": field("MaximumQoS", "Byte", "Any", enum=[0, 1]),
                "RetainAvailable": field("RetainAvailable", "Byte", "Any", enum=[0, 1]),
                "MaximumPacketSize": field("MaximumPacketSize", "Four Byte Integer", "Any", range_=[1, 0xFFFFFFFF]),
                "AssignedClientIdentifier": field("AssignedClientIdentifier", "UTF-8 String", "Any", required=False),
                "TopicAliasMaximum": field("TopicAliasMaximum", "Two Byte Integer", "Any", range_=[0, 65535]),
                "ReasonString": field("ReasonString", "UTF-8 String", "Any", required=False),
                "UserProperty": field("UserProperty", "UTF-8 String Pair", "Any", repeatable=True),
                "WildcardSubscriptionAvailable": field("WildcardSubscriptionAvailable", "Byte", "Any", enum=[0, 1]),
                "SubscriptionIdentifierAvailable": field("SubscriptionIdentifierAvailable", "Byte", "Any", enum=[0, 1]),
                "SharedSubscriptionAvailable": field("SharedSubscriptionAvailable", "Byte", "Any", enum=[0, 1]),
                "ServerKeepAlive": field("ServerKeepAlive", "Two Byte Integer", "Any", range_=[0, 65535]),
                "ResponseInformation": field("ResponseInformation", "UTF-8 String", "Any", required=False),
                "ServerReference": field("ServerReference", "UTF-8 String", "Any", required=False),
                "AuthenticationMethod": field("AuthenticationMethod", "UTF-8 String", "Any", required=False),
                "AuthenticationData": field("AuthenticationData", "Binary Data", "Any", required=False),
            },
        )
    return {
        "packetType": "CONNACK",
        "version": version,
        "controlPacketType": 2,
        "description": "连接确认报文",
        "FixedHeader": _fixed_header(2, "0000"),
        "VariableHeader": vh,
        "Payload": {},
    }


def _publish_template(version: str) -> dict[str, Any]:
    vh: dict[str, Any] = {
        "TopicName": field("TopicName", "UTF-8 String", "Any", description="发布主题，不得包含通配符"),
        "PacketIdentifier": field(
            "PacketIdentifier", "Two Byte Integer", "Any", range_=[1, 65535],
            dependency="5", required=False, description="QoS>0 时存在",
        ),
    }
    if version == "v5.0":
        vh["Properties"] = field(
            "Properties", "PropertySet", "Any",
            fields={
                "PayloadFormatIndicator": field("PayloadFormatIndicator", "Byte", "Any", enum=[0, 1]),
                "MessageExpiryInterval": field("MessageExpiryInterval", "Four Byte Integer", "Any", range_=[0, 0xFFFFFFFF]),
                "TopicAlias": field("TopicAlias", "Two Byte Integer", "Any", range_=[1, 65535]),
                "ResponseTopic": field("ResponseTopic", "UTF-8 String", "Any", required=False),
                "CorrelationData": field("CorrelationData", "Binary Data", "Any", required=False),
                "UserProperty": field("UserProperty", "UTF-8 String Pair", "Any", repeatable=True),
                "SubscriptionIdentifier": field("SubscriptionIdentifier", "Variable Byte Integer", "Any", range_=[1, 268435455], repeatable=True, dependency="46"),
                "ContentType": field("ContentType", "UTF-8 String", "Any", required=False),
            },
        )
    return {
        "packetType": "PUBLISH",
        "version": version,
        "controlPacketType": 3,
        "description": "发布消息",
        "FixedHeader": {
            "PacketType": field("PacketType", "Bit", "0011", dependency="3"),
            "Flags": {"name": "Flags", "type": "Bitfield", "value": "Any", "dependency": "3", "fields": _publish_flags()},
            "RemainingLength": field("RemainingLength", "VariableByteInteger", "Any", range_=[0, 268435455]),
        },
        "VariableHeader": vh,
        "Payload": {"Payload": field("Payload", "Binary Data", "Any", description="应用消息内容")},
    }


def _ack_template(name: str, value: int, version: str) -> dict[str, Any]:
    vh: dict[str, Any] = {
        "PacketIdentifier": field("PacketIdentifier", "Two Byte Integer", "Any", range_=[1, 65535]),
    }
    if version == "v5.0":
        vh["ReasonCode"] = field("ReasonCode", "Byte", "Any", enum=[0, 0x10, 0x11, 0x12, 0x13, 0x80, 0x83, 0x87, 0x91, 0x97, 0x99]),
        vh["Properties"] = field(
            "Properties", "PropertySet", "Any",
            fields={
                "ReasonString": field("ReasonString", "UTF-8 String", "Any", required=False),
                "UserProperty": field("UserProperty", "UTF-8 String Pair", "Any", repeatable=True),
            },
        )
    return {
        "packetType": name,
        "version": version,
        "controlPacketType": value,
        "description": {
            "PUBACK": "QoS 1 消息确认",
            "PUBREC": "QoS 2 消息收到",
            "PUBREL": "QoS 2 消息释放",
            "PUBCOMP": "QoS 2 消息完成",
        }[name],
        "FixedHeader": _fixed_header(value, "0010" if name == "PUBREL" else "0000"),
        "VariableHeader": vh,
        "Payload": {},
    }


def _subscribe_template(version: str) -> dict[str, Any]:
    vh: dict[str, Any] = {
        "PacketIdentifier": field("PacketIdentifier", "Two Byte Integer", "Any", range_=[1, 65535]),
    }
    if version == "v5.0":
        vh["Properties"] = field(
            "Properties", "PropertySet", "Any",
            fields={
                "SubscriptionIdentifier": field("SubscriptionIdentifier", "Variable Byte Integer", "Any", range_=[1, 268435455], dependency="2"),
                "UserProperty": field("UserProperty", "UTF-8 String Pair", "Any", repeatable=True),
            },
        )
    options: dict[str, Any] = {
        "QoS": field("QoS", "Bit", "Any", range_=[0, 2]),
    }
    if version == "v5.0":
        options.update({
            "NoLocal": field("NoLocal", "Bit", "Any", enum=[0, 1]),
            "RetainAsPublished": field("RetainAsPublished", "Bit", "Any", enum=[0, 1]),
            "RetainHandling": field("RetainHandling", "Bit", "Any", enum=[0, 1, 2]),
        })
    return {
        "packetType": "SUBSCRIBE",
        "version": version,
        "controlPacketType": 8,
        "description": "客户端订阅请求",
        "FixedHeader": _fixed_header(8, "0010"),
        "VariableHeader": vh,
        "Payload": {
            "Subscriptions": {
                "name": "Subscriptions",
                "type": "List<Subscription>",
                "value": "Any",
                "min": 1,
                "max": 8,
                "fields": {
                    "TopicFilter": field("TopicFilter", "UTF-8 String", "Any"),
                    "SubscriptionOptions": {
                        "name": "SubscriptionOptions", "type": "Bitfield", "value": "Any",
                        "fields": options,
                    },
                },
            }
        },
    }


def _suback_template(version: str) -> dict[str, Any]:
    vh: dict[str, Any] = {
        "PacketIdentifier": field("PacketIdentifier", "Two Byte Integer", "Any", range_=[1, 65535]),
    }
    if version == "v5.0":
        vh["Properties"] = field(
            "Properties", "PropertySet", "Any",
            fields={
                "ReasonString": field("ReasonString", "UTF-8 String", "Any", required=False),
                "UserProperty": field("UserProperty", "UTF-8 String Pair", "Any", repeatable=True),
            },
        )
    return {
        "packetType": "SUBACK",
        "version": version,
        "controlPacketType": 9,
        "description": "订阅确认",
        "FixedHeader": _fixed_header(9, "0000"),
        "VariableHeader": vh,
        "Payload": {
            "ReasonCodes": {
                "name": "ReasonCodes", "type": "List<Byte>", "value": "Any",
                "min": 1, "max": 8,
                "enum": [0, 1, 2, 0x80, 0x83, 0x87, 0x8F, 0x91, 0x97, 0x9E, 0xA1, 0xA2],
            }
        },
    }


def _unsubscribe_template(version: str) -> dict[str, Any]:
    vh: dict[str, Any] = {
        "PacketIdentifier": field("PacketIdentifier", "Two Byte Integer", "Any", range_=[1, 65535]),
    }
    if version == "v5.0":
        vh["Properties"] = field(
            "Properties", "PropertySet", "Any",
            fields={"UserProperty": field("UserProperty", "UTF-8 String Pair", "Any", repeatable=True)},
        )
    return {
        "packetType": "UNSUBSCRIBE",
        "version": version,
        "controlPacketType": 10,
        "description": "取消订阅请求",
        "FixedHeader": _fixed_header(10, "0010"),
        "VariableHeader": vh,
        "Payload": {
            "TopicFilters": {
                "name": "TopicFilters", "type": "List<UTF-8 String>", "value": "Any",
                "min": 1, "max": 8,
            }
        },
    }


def _unsuback_template(version: str) -> dict[str, Any]:
    vh: dict[str, Any] = {
        "PacketIdentifier": field("PacketIdentifier", "Two Byte Integer", "Any", range_=[1, 65535]),
    }
    if version == "v5.0":
        vh["Properties"] = field(
            "Properties", "PropertySet", "Any",
            fields={
                "ReasonString": field("ReasonString", "UTF-8 String", "Any", required=False),
                "UserProperty": field("UserProperty", "UTF-8 String Pair", "Any", repeatable=True),
            },
        )
    payload: dict[str, Any] = {}
    if version == "v5.0":
        payload["ReasonCodes"] = {
            "name": "ReasonCodes", "type": "List<Byte>", "value": "Any",
            "min": 1, "max": 8, "enum": [0, 0x11, 0x80, 0x83, 0x87, 0x91],
        }
    return {
        "packetType": "UNSUBACK",
        "version": version,
        "controlPacketType": 11,
        "description": "取消订阅确认",
        "FixedHeader": _fixed_header(11, "0000"),
        "VariableHeader": vh,
        "Payload": payload,
    }


def _ping_template(name: str, value: int) -> dict[str, Any]:
    return {
        "packetType": name,
        "version": "v5.0",
        "controlPacketType": value,
        "description": "心跳请求" if name == "PINGREQ" else "心跳响应",
        "FixedHeader": _fixed_header(value, "0000"),
        "VariableHeader": {},
        "Payload": {},
    }


def _disconnect_template(version: str) -> dict[str, Any]:
    vh: dict[str, Any] = {}
    if version == "v5.0":
        vh["ReasonCode"] = field("ReasonCode", "Byte", "Any", enum=[0, 0x04, 0x80, 0x81, 0x82, 0x83, 0x87, 0x89, 0x8B, 0x8D, 0x8E, 0x8F, 0x90, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2])
        vh["Properties"] = field(
            "Properties", "PropertySet", "Any",
            fields={
                "SessionExpiryInterval": field("SessionExpiryInterval", "Four Byte Integer", "Any", range_=[0, 0xFFFFFFFF]),
                "ReasonString": field("ReasonString", "UTF-8 String", "Any", required=False),
                "UserProperty": field("UserProperty", "UTF-8 String Pair", "Any", repeatable=True),
                "ServerReference": field("ServerReference", "UTF-8 String", "Any", required=False),
            },
        )
    return {
        "packetType": "DISCONNECT",
        "version": version,
        "controlPacketType": 14,
        "description": "断开连接",
        "FixedHeader": _fixed_header(14, "0000"),
        "VariableHeader": vh,
        "Payload": {},
    }


def _auth_template() -> dict[str, Any]:
    return {
        "packetType": "AUTH",
        "version": "v5.0",
        "controlPacketType": 15,
        "description": "认证交换（MQTT v5.0 特有）",
        "FixedHeader": _fixed_header(15, "0000"),
        "VariableHeader": {
            "ReasonCode": field("ReasonCode", "Byte", "Any", enum=[0, 0x18, 0x19]),
            "Properties": field(
                "Properties", "PropertySet", "Any",
                fields={
                    "AuthenticationMethod": field("AuthenticationMethod", "UTF-8 String", "Any", required=False),
                    "AuthenticationData": field("AuthenticationData", "Binary Data", "Any", required=False),
                    "ReasonString": field("ReasonString", "UTF-8 String", "Any", required=False),
                    "UserProperty": field("UserProperty", "UTF-8 String Pair", "Any", repeatable=True),
                },
            ),
        },
        "Payload": {},
    }


def build_templates() -> dict[str, dict[str, Any]]:
    """Return the 27 logical templates keyed by ``version/type``."""
    templates: dict[str, dict[str, Any]] = {}
    for version in ("v3.1.1", "v5.0"):
        templates[f"{version}/CONNECT"] = _connect_template(version)
        templates[f"{version}/CONNACK"] = _connack_template(version)
        templates[f"{version}/PUBLISH"] = _publish_template(version)
        for name, value in (("PUBACK", 4), ("PUBREC", 5), ("PUBREL", 6), ("PUBCOMP", 7)):
            templates[f"{version}/{name}"] = _ack_template(name, value, version)
        templates[f"{version}/SUBSCRIBE"] = _subscribe_template(version)
        templates[f"{version}/SUBACK"] = _suback_template(version)
        templates[f"{version}/UNSUBSCRIBE"] = _unsubscribe_template(version)
        templates[f"{version}/UNSUBACK"] = _unsuback_template(version)
        templates[f"{version}/DISCONNECT"] = _disconnect_template(version)
    # PINGREQ/PINGRESP are version-independent: 12 per-version specific
    # packets + 2 shared + AUTH(v5) = 27 logical templates.
    templates["*/PINGREQ"] = _ping_template("PINGREQ", 12)
    templates["*/PINGRESP"] = _ping_template("PINGRESP", 13)
    templates["v5.0/AUTH"] = _auth_template()
    return templates


def export_templates(path: str | Path | None = None) -> Path:
    target = Path(path) if path else DATA_DIR / "templates.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    data = build_templates()
    target.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


class TemplateStore:
    """Lookup helper around the 27 templates."""

    def __init__(self, templates: dict[str, dict[str, Any]] | None = None) -> None:
        self.templates = templates or build_templates()

    @classmethod
    def load(cls, path: str | Path | None = None) -> "TemplateStore":
        file = Path(path) if path else DATA_DIR / "templates.json"
        if file.exists():
            try:
                data = json.loads(file.read_text(encoding="utf-8"))
                if data:
                    return cls(data)
            except (OSError, json.JSONDecodeError):
                pass
        return cls(build_templates())

    def get(self, version: str, packet_type: str) -> dict[str, Any]:
        key = f"{version}/{packet_type}"
        if key in self.templates:
            return deepcopy(self.templates[key])
        key = f"*/{packet_type}"
        if key in self.templates:
            return deepcopy(self.templates[key])
        raise KeyError(f"no template for {version}/{packet_type}")

    def keys(self) -> list[str]:
        return sorted(self.templates)

    def versions_for(self, packet_type: str) -> list[str]:
        return [v for v in ("v3.1.1", "v5.0") if f"{v}/{packet_type}" in self.templates]

    def packet_types(self, version: str | None = None) -> list[str]:
        types = set()
        for key in self.templates:
            v, ptype = key.split("/", 1)
            if version is None or v in (version, "*"):
                types.add(ptype)
        return sorted(types)

    def field(self, version: str, packet_type: str, path: str) -> dict[str, Any] | None:
        """Find a field by dot path or by bare name (recursive)."""
        template = self.get(version, packet_type)
        parts = path.split(".")
        node: Any = template
        for part in parts:
            if not isinstance(node, dict):
                return None
            if part in node:
                node = node[part]
                continue
            found = self._find_name(node, part)
            if found is None:
                return None
            node = found
        return node if isinstance(node, dict) else None

    @classmethod
    def _find_name(cls, node: dict[str, Any], name: str) -> dict[str, Any] | None:
        for key, value in node.items():
            if key == name and isinstance(value, dict):
                return value
            if isinstance(value, dict):
                if value.get("name") == name:
                    return value
                found = cls._find_name(value, name)
                if found is not None:
                    return found
        return None

    def count(self) -> int:
        return len(self.templates)
