"""Unit tests for the 27 templates and 63 dependency rules."""

from __future__ import annotations

import unittest

from smf.knowledge.rules import RuleBase
from smf.knowledge.templates import TemplateStore
from smf.knowledge.layers import build_layers
from smf.model import Packet, Seed


class KnowledgeBaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.templates = TemplateStore.load()
        cls.rules = RuleBase.load()

    def test_counts(self) -> None:
        self.assertEqual(self.templates.count(), 27)
        self.assertEqual(self.rules.count(), 63)
        self.assertEqual(sum(1 for r in self.rules.rules if r.scope == "packet"), 50)
        self.assertEqual(sum(1 for r in self.rules.rules if r.scope == "session"), 13)

    def test_reference_rules_exist(self) -> None:
        self.assertIsNotNone(self.rules.get(1))
        self.assertIsNotNone(self.rules.get(2))
        self.assertIsNotNone(self.rules.get(3))
        self.assertIsNotNone(self.rules.get(4))
        self.assertIsNotNone(self.rules.get(5))
        self.assertIsNotNone(self.rules.get(9))
        self.assertIsNotNone(self.rules.get(15))

    def test_all_templates_have_layers(self) -> None:
        for key in self.templates.keys():
            template = self.templates.templates[key]
            for layer in ("FixedHeader", "VariableHeader", "Payload"):
                self.assertIn(layer, template, key)
            self.assertIn("PacketType", template["FixedHeader"])
            self.assertIn("RemainingLength", template["FixedHeader"])

    def test_password_dependency(self) -> None:
        packet = Packet("CONNECT", "v5.0", {
            "password_flag": True,
            "username_flag": True,
            "username": "u",
            "client_id": "c",
        })
        violations = [v for v in self.rules.check_packet(packet) if v.rule_id == 1]
        self.assertTrue(violations)
        packet.fields["password"] = b"p"
        violations = [v for v in self.rules.check_packet(packet) if v.rule_id == 1]
        self.assertFalse(violations)

    def test_publish_qos_constraint(self) -> None:
        packet = Packet("PUBLISH", "v5.0", {"topic": "a", "qos": 3, "payload": b""})
        violations = self.rules.check_packet(packet)
        self.assertTrue(any(v.rule_id == 11 for v in violations))

    def test_publish_topic_wildcard(self) -> None:
        packet = Packet("PUBLISH", "v5.0", {"topic": "a/+/b", "qos": 0, "payload": b""})
        violations = self.rules.check_packet(packet)
        self.assertTrue(any(v.rule_id == 20 for v in violations))

    def test_range_query(self) -> None:
        self.assertEqual(self.rules.query_range("QoS", "PUBLISH"), (0, 2))
        low, high = self.rules.query_range("SubscriptionIdentifier", "SUBSCRIBE")
        self.assertEqual((low, high), (1, 268435455))

    def test_sequence_order(self) -> None:
        packets = [
            Packet("PUBLISH", "v5.0", {"topic": "a", "qos": 0, "payload": b""}),
            Packet("CONNECT", "v5.0", {"client_id": "c"}),
        ]
        violations = self.rules.check_sequence(packets)
        self.assertTrue(any(v.rule_id == 4 for v in violations))
        self.assertTrue(any(v.rule_id == 53 for v in violations))

    def test_sequence_duplicate_packet_id(self) -> None:
        packets = [
            Packet("CONNECT", "v5.0", {"client_id": "c"}),
            Packet("PUBLISH", "v5.0", {"topic": "a", "qos": 1, "packet_id": 7, "payload": b""}),
            Packet("PUBLISH", "v5.0", {"topic": "b", "qos": 1, "packet_id": 7, "payload": b""}),
        ]
        violations = self.rules.check_sequence(packets)
        self.assertTrue(any(v.rule_id == 61 for v in violations))

    def test_layered_view(self) -> None:
        layers = build_layers("v5.0", self.templates, self.rules)
        self.assertEqual(layers.structure["template_count"], 15)
        self.assertGreaterEqual(layers.behavior["rule_count"], 60)
        self.assertIn("VariableByteInteger", layers.base["encodings"])
        self.assertTrue(layers.behavior["states"])

    def test_seed_dependency_metadata(self) -> None:
        seed = Seed.create(Packet("CONNECT", "v5.0", {"password_flag": True}))
        self.assertEqual(seed.packet_type, "CONNECT")


if __name__ == "__main__":
    unittest.main()
