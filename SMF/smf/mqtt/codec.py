"""MQTT v3.1.1 / v5.0 wire codec.

The codec is deliberately self-contained (no paho dependency) because the
fuzzer must be able to emit *deliberately malformed* byte sequences, which a
regular client library refuses to do.

Only the pieces needed by SMF are modelled: the 15 MQTT v5 control packet
types, their v3.1.1 counterparts, variable byte integers, UTF-8/binary fields
and the MQTT v5 property system.
"""

from __future__ import annotations

import struct
from typing import Any, Iterable

from smf.model import Packet


class ProtocolError(ValueError):
    """Raised when a byte sequence cannot be parsed as MQTT."""


class NeedMoreData(ProtocolError):
    """Raised by :func:`decode_packet` when the buffer is incomplete."""


PACKET_TYPE_VALUES: dict[str, int] = {
    "CONNECT": 1,
    "CONNACK": 2,
    "PUBLISH": 3,
    "PUBACK": 4,
    "PUBREC": 5,
    "PUBREL": 6,
    "PUBCOMP": 7,
    "SUBSCRIBE": 8,
    "SUBACK": 9,
    "UNSUBSCRIBE": 10,
    "UNSUBACK": 11,
    "PINGREQ": 12,
    "PINGRESP": 13,
    "DISCONNECT": 14,
    "AUTH": 15,
}
PACKET_NAMES: dict[int, str] = {v: k for k, v in PACKET_TYPE_VALUES.items()}

FIXED_FLAGS: dict[str, int] = {
    "PUBREL": 0x02,
    "SUBSCRIBE": 0x02,
    "UNSUBSCRIBE": 0x02,
}

MAX_REMAINING_LENGTH = 268_435_455


# ---------------------------------------------------------------------------
# primitive codecs
# ---------------------------------------------------------------------------
def encode_varint(value: int) -> bytes:
    """Encode an MQTT Variable Byte Integer (1..4 bytes)."""
    if not isinstance(value, int):
        raise ProtocolError(f"varint must be int, got {type(value)!r}")
    if value < 0 or value > MAX_REMAINING_LENGTH:
        raise ProtocolError(f"varint out of range: {value}")
    out = bytearray()
    while True:
        digit = value % 128
        value //= 128
        if value > 0:
            digit |= 0x80
        out.append(digit)
        if value == 0:
            break
    return bytes(out)


def decode_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode a variable byte integer, returning ``(value, bytes_consumed)``."""
    multiplier = 1
    value = 0
    consumed = 0
    while True:
        if offset + consumed >= len(data):
            raise NeedMoreData("incomplete variable byte integer")
        byte = data[offset + consumed]
        consumed += 1
        value += (byte & 0x7F) * multiplier
        if consumed > 4:
            raise ProtocolError("malformed variable byte integer (>4 bytes)")
        if not (byte & 0x80):
            break
        multiplier *= 128
    return value, consumed


def encode_u16(value: int) -> bytes:
    if value < 0 or value > 0xFFFF:
        raise ProtocolError(f"two byte integer out of range: {value}")
    return struct.pack("!H", value)


def encode_u32(value: int) -> bytes:
    if value < 0 or value > 0xFFFFFFFF:
        raise ProtocolError(f"four byte integer out of range: {value}")
    return struct.pack("!I", value)


def decode_u16(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 2 > len(data):
        raise NeedMoreData("incomplete two byte integer")
    return struct.unpack_from("!H", data, offset)[0], offset + 2


def decode_u32(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 4 > len(data):
        raise NeedMoreData("incomplete four byte integer")
    return struct.unpack_from("!I", data, offset)[0], offset + 4


def encode_utf8(value: str) -> bytes:
    raw = value.encode("utf-8")
    if len(raw) > 0xFFFF:
        raise ProtocolError("UTF-8 string longer than 65535 bytes")
    return encode_u16(len(raw)) + raw


def decode_utf8(data: bytes, offset: int) -> tuple[str, int]:
    length, offset = decode_u16(data, offset)
    end = offset + length
    if end > len(data):
        raise NeedMoreData("incomplete UTF-8 string")
    try:
        value = data[offset:end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError(f"invalid UTF-8 string: {exc}") from exc
    return value, end


def encode_binary(value: bytes | bytearray | memoryview) -> bytes:
    raw = bytes(value)
    if len(raw) > 0xFFFF:
        raise ProtocolError("binary data longer than 65535 bytes")
    return encode_u16(len(raw)) + raw


def decode_binary(data: bytes, offset: int) -> tuple[bytes, int]:
    length, offset = decode_u16(data, offset)
    end = offset + length
    if end > len(data):
        raise NeedMoreData("incomplete binary data")
    return data[offset:end], end


# ---------------------------------------------------------------------------
# MQTT v5 properties
# ---------------------------------------------------------------------------
# id -> (canonical name, wire type, repeatable)
PROPERTY_SPECS: dict[int, tuple[str, str, bool]] = {
    0x01: ("PayloadFormatIndicator", "byte", False),
    0x02: ("MessageExpiryInterval", "uint32", False),
    0x03: ("ContentType", "utf8", False),
    0x08: ("ResponseTopic", "utf8", False),
    0x09: ("CorrelationData", "binary", False),
    0x0B: ("SubscriptionIdentifier", "varint", True),
    0x11: ("SessionExpiryInterval", "uint32", False),
    0x12: ("AssignedClientIdentifier", "utf8", False),
    0x13: ("ServerKeepAlive", "uint16", False),
    0x15: ("AuthenticationMethod", "utf8", False),
    0x16: ("AuthenticationData", "binary", False),
    0x17: ("RequestProblemInformation", "byte", False),
    0x18: ("WillDelayInterval", "uint32", False),
    0x19: ("RequestResponseInformation", "byte", False),
    0x1A: ("ResponseInformation", "utf8", False),
    0x1C: ("ServerReference", "utf8", False),
    0x1F: ("ReasonString", "utf8", False),
    0x21: ("ReceiveMaximum", "uint16", False),
    0x22: ("TopicAliasMaximum", "uint16", False),
    0x23: ("TopicAlias", "uint16", False),
    0x24: ("MaximumQoS", "byte", False),
    0x25: ("RetainAvailable", "byte", False),
    0x26: ("UserProperty", "pair", True),
    0x27: ("MaximumPacketSize", "uint32", False),
    0x28: ("WildcardSubscriptionAvailable", "byte", False),
    0x29: ("SubscriptionIdentifierAvailable", "byte", False),
    0x2A: ("SharedSubscriptionAvailable", "byte", False),
}
PROPERTY_IDS: dict[str, int] = {name: pid for pid, (name, _, _) in PROPERTY_SPECS.items()}
PROPERTY_TYPES: dict[str, str] = {name: typ for _, (name, typ, _) in PROPERTY_SPECS.items()}
REPEATABLE_PROPERTIES = {name for _, (name, _, rep) in PROPERTY_SPECS.items() if rep}

# Properties that are legal per packet type (used by rule checks / mutation).
ALLOWED_PROPERTIES: dict[str, set[str]] = {
    "CONNECT": {
        "SessionExpiryInterval", "ReceiveMaximum", "MaximumPacketSize",
        "TopicAliasMaximum", "RequestResponseInformation",
        "RequestProblemInformation", "UserProperty", "AuthenticationMethod",
        "AuthenticationData",
    },
    "CONNACK": {
        "SessionExpiryInterval", "ReceiveMaximum", "MaximumQoS", "RetainAvailable",
        "MaximumPacketSize", "AssignedClientIdentifier", "TopicAliasMaximum",
        "ReasonString", "UserProperty", "WildcardSubscriptionAvailable",
        "SubscriptionIdentifierAvailable", "SharedSubscriptionAvailable",
        "ServerKeepAlive", "ResponseInformation", "ServerReference",
        "AuthenticationMethod", "AuthenticationData",
    },
    "PUBLISH": {
        "PayloadFormatIndicator", "MessageExpiryInterval", "TopicAlias",
        "ResponseTopic", "CorrelationData", "UserProperty", "SubscriptionIdentifier",
        "ContentType",
    },
    "PUBACK": {"ReasonString", "UserProperty"},
    "PUBREC": {"ReasonString", "UserProperty"},
    "PUBREL": {"ReasonString", "UserProperty"},
    "PUBCOMP": {"ReasonString", "UserProperty"},
    "SUBSCRIBE": {"SubscriptionIdentifier", "UserProperty"},
    "SUBACK": {"ReasonString", "UserProperty"},
    "UNSUBSCRIBE": {"UserProperty"},
    "UNSUBACK": {"ReasonString", "UserProperty"},
    "DISCONNECT": {
        "SessionExpiryInterval", "ReasonString", "UserProperty", "ServerReference",
    },
    "AUTH": {"AuthenticationMethod", "AuthenticationData", "ReasonString", "UserProperty"},
    "PINGREQ": set(),
    "PINGRESP": set(),
}


def encode_property_value(prop_type: str, value: Any) -> bytes:
    if prop_type == "byte":
        if not 0 <= int(value) <= 0xFF:
            raise ProtocolError(f"byte property out of range: {value}")
        return bytes([int(value)])
    if prop_type == "uint16":
        return encode_u16(int(value))
    if prop_type == "uint32":
        return encode_u32(int(value))
    if prop_type == "varint":
        return encode_varint(int(value))
    if prop_type == "utf8":
        return encode_utf8(str(value))
    if prop_type == "binary":
        if isinstance(value, str):
            value = value.encode("utf-8")
        return encode_binary(bytes(value))
    if prop_type == "pair":
        key, val = value
        return encode_utf8(str(key)) + encode_utf8(str(val))
    raise ProtocolError(f"unknown property type: {prop_type}")


def decode_property_value(data: bytes, offset: int, prop_type: str) -> tuple[Any, int]:
    if prop_type == "byte":
        if offset >= len(data):
            raise NeedMoreData("incomplete byte property")
        return data[offset], offset + 1
    if prop_type == "uint16":
        return decode_u16(data, offset)
    if prop_type == "uint32":
        return decode_u32(data, offset)
    if prop_type == "varint":
        value, consumed = decode_varint(data, offset)
        return value, offset + consumed
    if prop_type == "utf8":
        return decode_utf8(data, offset)
    if prop_type == "binary":
        return decode_binary(data, offset)
    if prop_type == "pair":
        key, offset = decode_utf8(data, offset)
        val, offset = decode_utf8(data, offset)
        return (key, val), offset
    raise ProtocolError(f"unknown property type: {prop_type}")


def encode_properties(props: dict[str, Any] | None, version: str) -> bytes:
    """Encode a v5 property section (including its length prefix)."""
    if version != "v5.0":
        return b""
    if not props:
        return b"\x00"
    body = bytearray()
    for name, value in props.items():
        if name not in PROPERTY_IDS:
            raise ProtocolError(f"unknown MQTT property: {name}")
        pid = PROPERTY_IDS[name]
        _, prop_type, repeatable = PROPERTY_SPECS[pid]
        values = value if (repeatable and isinstance(value, (list, tuple)) and not (
            prop_type == "pair" and len(value) == 2 and all(isinstance(x, str) for x in value)
        )) else [value]
        for item in values:
            body.append(pid)
            body += encode_property_value(prop_type, item)
    return encode_varint(len(body)) + bytes(body)


def decode_properties(data: bytes, offset: int, version: str) -> tuple[dict[str, Any], int]:
    if version != "v5.0":
        return {}, offset
    length, consumed = decode_varint(data, offset)
    offset += consumed
    end = offset + length
    if end > len(data):
        raise NeedMoreData("incomplete property section")
    props: dict[str, Any] = {}
    while offset < end:
        pid = data[offset]
        offset += 1
        spec = PROPERTY_SPECS.get(pid)
        if spec is None:
            raise ProtocolError(f"unknown MQTT property id 0x{pid:02x}")
        name, prop_type, repeatable = spec
        value, offset = decode_property_value(data, offset, prop_type)
        if repeatable:
            props.setdefault(name, []).append(value)
        else:
            props[name] = value
    if offset != end:
        raise ProtocolError("property section length mismatch")
    return props, end


# ---------------------------------------------------------------------------
# packet body encoders
# ---------------------------------------------------------------------------
def _connect_body(packet: Packet) -> bytes:
    f = packet.fields
    version = packet.version
    level = int(f.get("protocol_level", 5 if version == "v5.0" else 4))
    clean = 1 if f.get("clean_start", True) else 0
    will_flag = bool(f.get("will_flag", f.get("will_topic") is not None))
    will_qos = int(f.get("will_qos", 0)) & 0x03
    will_retain = 1 if f.get("will_retain", False) else 0
    username_flag = bool(f.get("username_flag", f.get("username") is not None))
    password_flag = bool(f.get("password_flag", f.get("password") is not None))
    flags = (
        (1 if username_flag else 0) << 7
        | (1 if password_flag else 0) << 6
        | (will_retain & 1) << 5
        | (will_qos & 0x03) << 3
        | (1 if will_flag else 0) << 2
        | clean << 1
    )
    body = bytearray()
    body += encode_utf8(f.get("protocol_name", "MQTT"))
    body.append(level)
    body.append(flags)
    body += encode_u16(int(f.get("keep_alive", 60)))
    body += encode_properties(f.get("properties"), version)
    body += encode_utf8(str(f.get("client_id", "")))
    if will_flag:
        if version == "v5.0":
            body += encode_properties(f.get("will_properties"), version)
        body += encode_utf8(str(f.get("will_topic", "")))
        will_payload = f.get("will_payload", b"")
        if isinstance(will_payload, str):
            will_payload = will_payload.encode("utf-8")
        body += encode_binary(will_payload)
    if username_flag:
        body += encode_utf8(str(f.get("username", "")))
    if password_flag:
        password = f.get("password", b"")
        if isinstance(password, str):
            password = password.encode("utf-8")
        body += encode_binary(password)
    return bytes(body)


def _connack_body(packet: Packet) -> bytes:
    f = packet.fields
    flags = 1 if f.get("session_present", False) else 0
    reason = int(f.get("reason_code", 0))
    body = bytearray([flags, reason & 0xFF])
    body += encode_properties(f.get("properties"), packet.version)
    return bytes(body)


def _publish_body(packet: Packet) -> bytes:
    f = packet.fields
    qos = int(f.get("qos", 0))
    body = bytearray()
    body += encode_utf8(str(f.get("topic", "")))
    if qos > 0:
        body += encode_u16(int(f.get("packet_id", 1)))
    body += encode_properties(f.get("properties"), packet.version)
    payload = f.get("payload", b"")
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    body += bytes(payload)
    return bytes(body)


def _ack_body(packet: Packet) -> bytes:
    f = packet.fields
    packet_id = int(f.get("packet_id", 1))
    body = bytearray(encode_u16(packet_id))
    if packet.version == "v5.0":
        reason = int(f.get("reason_code", 0))
        props = f.get("properties") or {}
        if reason != 0 or props or f.get("force_reason", False):
            body.append(reason & 0xFF)
            body += encode_properties(props, packet.version)
    return bytes(body)


def _subscribe_body(packet: Packet) -> bytes:
    f = packet.fields
    body = bytearray(encode_u16(int(f.get("packet_id", 1))))
    body += encode_properties(f.get("properties"), packet.version)
    subs = f.get("subscriptions")
    if subs is None:
        subs = [{"filter": t, "qos": 0} for t in f.get("topic_filters", [])]
    for sub in subs:
        if isinstance(sub, str):
            sub = {"filter": sub, "qos": 0}
        body += encode_utf8(str(sub.get("filter", "")))
        qos = int(sub.get("qos", 0)) & 0x03
        options = qos
        if packet.version == "v5.0":
            options |= (1 if sub.get("no_local") else 0) << 2
            options |= (1 if sub.get("retain_as_published") else 0) << 3
            options |= (int(sub.get("retain_handling", 0)) & 0x03) << 4
        body.append(options)
    return bytes(body)


def _suback_body(packet: Packet) -> bytes:
    f = packet.fields
    body = bytearray(encode_u16(int(f.get("packet_id", 1))))
    body += encode_properties(f.get("properties"), packet.version)
    body += bytes(int(code) & 0xFF for code in f.get("reason_codes", [0]))
    return bytes(body)


def _unsubscribe_body(packet: Packet) -> bytes:
    f = packet.fields
    body = bytearray(encode_u16(int(f.get("packet_id", 1))))
    body += encode_properties(f.get("properties"), packet.version)
    for topic_filter in f.get("filters", f.get("topic_filters", [])):
        body += encode_utf8(str(topic_filter))
    return bytes(body)


def _unsuback_body(packet: Packet) -> bytes:
    f = packet.fields
    body = bytearray(encode_u16(int(f.get("packet_id", 1))))
    body += encode_properties(f.get("properties"), packet.version)
    if packet.version == "v5.0":
        body += bytes(int(code) & 0xFF for code in f.get("reason_codes", [0]))
    return bytes(body)


def _disconnect_body(packet: Packet) -> bytes:
    if packet.version != "v5.0":
        return b""
    f = packet.fields
    reason = int(f.get("reason_code", 0))
    props = f.get("properties") or {}
    if reason == 0 and not props and not f.get("force_reason", False):
        return b""
    return bytes([reason & 0xFF]) + encode_properties(props, packet.version)


def _auth_body(packet: Packet) -> bytes:
    if packet.version != "v5.0":
        raise ProtocolError("AUTH is only defined in MQTT v5.0")
    f = packet.fields
    reason = int(f.get("reason_code", 0))
    props = f.get("properties") or {}
    if reason == 0 and not props and not f.get("force_reason", False):
        return b""
    return bytes([reason & 0xFF]) + encode_properties(props, packet.version)


def encode_body(packet: Packet) -> bytes:
    if packet.raw_body is not None:
        return bytes(packet.raw_body)
    ptype = packet.packet_type.upper()
    if ptype == "CONNECT":
        return _connect_body(packet)
    if ptype == "CONNACK":
        return _connack_body(packet)
    if ptype == "PUBLISH":
        return _publish_body(packet)
    if ptype in ("PUBACK", "PUBREC", "PUBREL", "PUBCOMP"):
        return _ack_body(packet)
    if ptype == "SUBSCRIBE":
        return _subscribe_body(packet)
    if ptype == "SUBACK":
        return _suback_body(packet)
    if ptype == "UNSUBSCRIBE":
        return _unsubscribe_body(packet)
    if ptype == "UNSUBACK":
        return _unsuback_body(packet)
    if ptype in ("PINGREQ", "PINGRESP"):
        return b""
    if ptype == "DISCONNECT":
        return _disconnect_body(packet)
    if ptype == "AUTH":
        return _auth_body(packet)
    raise ProtocolError(f"unsupported packet type: {packet.packet_type}")


def packet_flags(packet: Packet) -> int:
    ptype = packet.packet_type.upper()
    if packet.flags is not None:
        return packet.flags & 0x0F
    if ptype == "PUBLISH":
        qos = int(packet.fields.get("qos", 0)) & 0x03
        dup = 1 if packet.fields.get("dup", False) else 0
        retain = 1 if packet.fields.get("retain", False) else 0
        return (dup << 3) | (qos << 1) | retain
    return FIXED_FLAGS.get(ptype, 0)


def encode_packet(packet: Packet) -> bytes:
    ptype = packet.packet_type.upper()
    if ptype not in PACKET_TYPE_VALUES:
        raise ProtocolError(f"unsupported packet type: {packet.packet_type}")
    if ptype == "AUTH" and packet.version != "v5.0":
        raise ProtocolError("AUTH is only defined in MQTT v5.0")
    body = encode_body(packet)
    flags = packet_flags(packet)
    header = bytes([(PACKET_TYPE_VALUES[ptype] << 4) | flags])
    return header + encode_varint(len(body)) + body


# ---------------------------------------------------------------------------
# packet body decoders
# ---------------------------------------------------------------------------
def _decode_connect(data: bytes, packet: Packet) -> None:
    f = packet.fields
    f["protocol_name"], off = decode_utf8(data, 0)
    if off >= len(data):
        raise NeedMoreData("missing protocol level")
    f["protocol_level"] = data[off]
    off += 1
    if off >= len(data):
        raise NeedMoreData("missing connect flags")
    flags = data[off]
    off += 1
    f["username_flag"] = bool(flags & 0x80)
    f["password_flag"] = bool(flags & 0x40)
    f["will_retain"] = bool(flags & 0x20)
    f["will_qos"] = (flags >> 3) & 0x03
    f["will_flag"] = bool(flags & 0x04)
    f["clean_start"] = bool(flags & 0x02)
    f["reserved_flag"] = bool(flags & 0x01)
    f["keep_alive"], off = decode_u16(data, off)
    f["properties"], off = decode_properties(data, off, packet.version)
    f["client_id"], off = decode_utf8(data, off)
    if f["will_flag"]:
        if packet.version == "v5.0":
            f["will_properties"], off = decode_properties(data, off, packet.version)
        f["will_topic"], off = decode_utf8(data, off)
        f["will_payload"], off = decode_binary(data, off)
    if f["username_flag"]:
        f["username"], off = decode_utf8(data, off)
    if f["password_flag"]:
        f["password"], off = decode_binary(data, off)
    f["_trailing"] = data[off:]


def _decode_connack(data: bytes, packet: Packet) -> None:
    if len(data) < 2:
        raise NeedMoreData("incomplete CONNACK")
    f = packet.fields
    f["session_present"] = bool(data[0] & 0x01)
    f["reason_code"] = data[1]
    f["properties"], off = decode_properties(data, 2, packet.version)
    f["_trailing"] = data[off:]


def _decode_publish(data: bytes, packet: Packet, flags: int) -> None:
    f = packet.fields
    f["dup"] = bool(flags & 0x08)
    f["qos"] = (flags >> 1) & 0x03
    f["retain"] = bool(flags & 0x01)
    f["topic"], off = decode_utf8(data, 0)
    if f["qos"] > 0:
        f["packet_id"], off = decode_u16(data, off)
    else:
        f["packet_id"] = None
    f["properties"], off = decode_properties(data, off, packet.version)
    f["payload"] = data[off:]


def _decode_ack(data: bytes, packet: Packet) -> None:
    f = packet.fields
    f["packet_id"], off = decode_u16(data, 0)
    if packet.version == "v5.0" and off < len(data):
        f["reason_code"] = data[off]
        off += 1
        f["properties"], off = decode_properties(data, off, packet.version)
    else:
        f["reason_code"] = 0
        f["properties"] = {}
    f["_trailing"] = data[off:]


def _decode_subscribe(data: bytes, packet: Packet) -> None:
    f = packet.fields
    f["packet_id"], off = decode_u16(data, 0)
    f["properties"], off = decode_properties(data, off, packet.version)
    subs: list[dict[str, Any]] = []
    while off < len(data):
        topic_filter, off = decode_utf8(data, off)
        if off >= len(data):
            raise NeedMoreData("missing subscription options")
        options = data[off]
        off += 1
        sub = {"filter": topic_filter, "qos": options & 0x03}
        if packet.version == "v5.0":
            sub["no_local"] = bool(options & 0x04)
            sub["retain_as_published"] = bool(options & 0x08)
            sub["retain_handling"] = (options >> 4) & 0x03
        subs.append(sub)
    f["subscriptions"] = subs


def _decode_suback(data: bytes, packet: Packet) -> None:
    f = packet.fields
    f["packet_id"], off = decode_u16(data, 0)
    f["properties"], off = decode_properties(data, off, packet.version)
    f["reason_codes"] = list(data[off:])


def _decode_unsubscribe(data: bytes, packet: Packet) -> None:
    f = packet.fields
    f["packet_id"], off = decode_u16(data, 0)
    f["properties"], off = decode_properties(data, off, packet.version)
    filters = []
    while off < len(data):
        topic_filter, off = decode_utf8(data, off)
        filters.append(topic_filter)
    f["filters"] = filters


def _decode_unsuback(data: bytes, packet: Packet) -> None:
    f = packet.fields
    f["packet_id"], off = decode_u16(data, 0)
    f["properties"], off = decode_properties(data, off, packet.version)
    f["reason_codes"] = list(data[off:]) if packet.version == "v5.0" else [0]


def _decode_disconnect(data: bytes, packet: Packet) -> None:
    f = packet.fields
    if packet.version != "v5.0" or not data:
        f["reason_code"] = 0
        f["properties"] = {}
        return
    f["reason_code"] = data[0]
    f["properties"], _ = decode_properties(data, 1, packet.version)


def _decode_auth(data: bytes, packet: Packet) -> None:
    f = packet.fields
    if not data:
        f["reason_code"] = 0
        f["properties"] = {}
        return
    f["reason_code"] = data[0]
    f["properties"], _ = decode_properties(data, 1, packet.version)


def decode_packet(data: bytes, version: str = "v5.0") -> tuple[Packet, int]:
    """Decode one packet from ``data``.

    Returns ``(packet, consumed_bytes)``.  Raises :class:`NeedMoreData` when the
    buffer does not yet contain a full packet.
    """
    if len(data) < 2:
        raise NeedMoreData("need at least two bytes for the fixed header")
    first = data[0]
    ptype_value = first >> 4
    flags = first & 0x0F
    if ptype_value not in PACKET_NAMES:
        raise ProtocolError(f"invalid control packet type {ptype_value}")
    remaining, consumed_len = decode_varint(data, 1)
    header_len = 1 + consumed_len
    end = header_len + remaining
    if end > len(data):
        raise NeedMoreData(f"incomplete packet: need {end} bytes, have {len(data)}")
    body = data[header_len:end]
    ptype = PACKET_NAMES[ptype_value]
    packet = Packet(packet_type=ptype, version=version, flags=flags)
    if ptype == "CONNECT" and len(body) >= 7 and body[2:6] == b"MQTT":
        # The first packet may arrive before the caller knows the protocol
        # version (the mock broker does not); sniff the protocol level so that
        # v3.1.1 CONNECT (no property section) is decoded correctly.
        packet.version = "v5.0" if body[6] == 5 else "v3.1.1"
    if ptype == "CONNECT":
        _decode_connect(body, packet)
    elif ptype == "CONNACK":
        _decode_connack(body, packet)
    elif ptype == "PUBLISH":
        _decode_publish(body, packet, flags)
    elif ptype in ("PUBACK", "PUBREC", "PUBREL", "PUBCOMP"):
        _decode_ack(body, packet)
    elif ptype == "SUBSCRIBE":
        _decode_subscribe(body, packet)
    elif ptype == "SUBACK":
        _decode_suback(body, packet)
    elif ptype == "UNSUBSCRIBE":
        _decode_unsubscribe(body, packet)
    elif ptype == "UNSUBACK":
        _decode_unsuback(body, packet)
    elif ptype in ("PINGREQ", "PINGRESP"):
        pass
    elif ptype == "DISCONNECT":
        _decode_disconnect(body, packet)
    elif ptype == "AUTH":
        _decode_auth(body, packet)
    return packet, end


def split_packets(data: bytes, version: str = "v5.0") -> tuple[list[Packet], bytes]:
    """Decode as many packets as possible, returning leftovers."""
    packets: list[Packet] = []
    offset = 0
    while offset < len(data):
        try:
            packet, consumed = decode_packet(data[offset:], version)
        except NeedMoreData:
            break
        packets.append(packet)
        offset += consumed
    return packets, data[offset:]


def iter_packets(data: bytes, version: str = "v5.0") -> Iterable[Packet]:
    packets, _ = split_packets(data, version)
    return packets
