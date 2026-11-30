"""Unit tests for the MQTT codec."""

from __future__ import annotations

import unittest

from smf.model import Packet
from smf.mqtt.codec import (
    NeedMoreData,
    ProtocolError,
    decode_packet,
    decode_varint,
    encode_packet,
    encode_varint,
)


class VarintTests(unittest.TestCase):
    def test_boundaries_roundtrip(self) -> None:
        for value in (0, 1, 127, 128, 16_383, 16_384, 2_097_151, 2_097_152, 268_435_455):
            encoded = encode_varint(value)
            self.assertEqual(decode_varint(encoded), (value, len(encoded)))

    def test_out_of_range(self) -> None:
        with self.assertRaises(ProtocolError):
            encode_varint(-1)
        with self.assertRaises(ProtocolError):
            encode_varint(268_435_456)

    def test_truncated(self) -> None:
        with self.assertRaises(NeedMoreData):
            decode_varint(b"\x80")


class PacketRoundtripTests(unittest.TestCase):
    def test_connect_v5(self) -> None:
        packet = Packet("CONNECT", "v5.0", {
            "client_id": "client-1",
            "clean_start": True,
            "keep_alive": 60,
            "username": "u",
            "password": b"p",
            "will_flag": True,
            "will_topic": "will/t",
            "will_payload": b"gone",
            "will_qos": 1,
            "properties": {"SessionExpiryInterval": 30, "ReceiveMaximum": 10},
        })
        raw = packet.to_bytes()
        decoded, consumed = decode_packet(raw, "v5.0")
        self.assertEqual(consumed, len(raw))
        self.assertEqual(decoded.fields["client_id"], "client-1")
        self.assertEqual(decoded.fields["properties"]["SessionExpiryInterval"], 30)
        self.assertEqual(decoded.fields["will_payload"], b"gone")

    def test_connect_v3_sniffed(self) -> None:
        packet = Packet("CONNECT", "v3.1.1", {
            "client_id": "c",
            "keep_alive": 10,
            "protocol_level": 4,
        })
        raw = packet.to_bytes()
        # decode without knowing the version => codec sniffs protocol level
        decoded, _ = decode_packet(raw, "v5.0")
        self.assertEqual(decoded.version, "v3.1.1")
        self.assertEqual(decoded.fields["client_id"], "c")

    def test_publish_qos_and_properties(self) -> None:
        for version in ("v3.1.1", "v5.0"):
            for qos in (0, 1, 2):
                fields = {"topic": "a/b", "qos": qos, "payload": b"data"}
                if qos:
                    fields["packet_id"] = 42
                if version == "v5.0":
                    fields["properties"] = {"UserProperty": [("k", "v")], "ContentType": "text/plain"}
                packet = Packet("PUBLISH", version, fields)
                decoded, _ = decode_packet(packet.to_bytes(), version)
                self.assertEqual(decoded.fields["qos"], qos)
                self.assertEqual(decoded.fields["payload"], b"data")
                if qos:
                    self.assertEqual(decoded.fields["packet_id"], 42)

    def test_subscribe_v5(self) -> None:
        packet = Packet("SUBSCRIBE", "v5.0", {
            "packet_id": 7,
            "subscriptions": [
                {"filter": "a/+", "qos": 1, "no_local": True},
                {"filter": "b/#", "qos": 2, "retain_handling": 2},
            ],
            "properties": {"SubscriptionIdentifier": 3},
        })
        decoded, _ = decode_packet(packet.to_bytes(), "v5.0")
        self.assertEqual(len(decoded.fields["subscriptions"]), 2)
        self.assertEqual(decoded.fields["subscriptions"][1]["qos"], 2)
        self.assertEqual(decoded.fields["properties"]["SubscriptionIdentifier"], [3])

    def test_ack_packets(self) -> None:
        for ptype in ("PUBACK", "PUBREC", "PUBREL", "PUBCOMP"):
            for version in ("v3.1.1", "v5.0"):
                packet = Packet(ptype, version, {"packet_id": 5})
                decoded, _ = decode_packet(packet.to_bytes(), version)
                self.assertEqual(decoded.fields["packet_id"], 5)
                self.assertEqual(decoded.packet_type, ptype)

    def test_ping_and_disconnect(self) -> None:
        for ptype in ("PINGREQ", "PINGRESP"):
            decoded, _ = decode_packet(Packet(ptype, "v5.0", {}).to_bytes(), "v5.0")
            self.assertEqual(decoded.packet_type, ptype)
        decoded, _ = decode_packet(Packet("DISCONNECT", "v5.0", {"reason_code": 0x8D}).to_bytes(), "v5.0")
        self.assertEqual(decoded.fields["reason_code"], 0x8D)

    def test_remaining_length_matches_body(self) -> None:
        packet = Packet("PUBLISH", "v5.0", {
            "topic": "long/topic",
            "qos": 0,
            "payload": b"x" * 300,
            "properties": {"UserProperty": [("a", "b")]},
        })
        raw = packet.to_bytes()
        self.assertEqual(raw[0] >> 4, 3)
        length, consumed = decode_varint(raw, 1)
        self.assertEqual(length, len(raw) - 1 - consumed)

    def test_auth_v3_rejected(self) -> None:
        with self.assertRaises(ProtocolError):
            encode_packet(Packet("AUTH", "v3.1.1", {}))


if __name__ == "__main__":
    unittest.main()
