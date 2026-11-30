"""Unit tests for seed generation, queues, topics and mutation."""

from __future__ import annotations

import random
import unittest

from smf.config import SMFConfig
from smf.engine.feedback import FeedbackController
from smf.engine.markov import MarkovChain
from smf.engine.mutation import PacketMutator, SequenceMutator, rewrite_topic
from smf.engine.sync import TopicSyncCenter
from smf.engine.topic import TopicGenerator
from smf.knowledge.rules import RuleBase
from smf.model import Packet, Seed, TopicEvent
from smf.seed.generator import SeedGenerator
from smf.seed.queue import HighPriorityQueue, OriginalSeedQueue, SeedScheduler
from smf.target.mock_broker import topic_matches


class SeedGeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.config = SMFConfig(seeds_per_packet=3, random_seed=7)
        cls.generator = SeedGenerator(cls.config)
        cls.rules = RuleBase.load()

    def test_corpus_is_valid(self) -> None:
        for version in ("v3.1.1", "v5.0"):
            corpus = self.generator.generate_corpus(version, 3)
            self.assertGreater(len(corpus), 30)
            for seed in corpus:
                errors = [v for v in self.rules.check_packet(seed.packet) if v.severity == "error"]
                self.assertEqual(errors, [], f"{version}/{seed.packet_type}: {errors}")
                self.assertTrue(seed.packet.to_bytes())

    def test_all_packet_types_instantiable(self) -> None:
        for version in ("v3.1.1", "v5.0"):
            for ptype in ("CONNECT", "CONNACK", "PUBLISH", "PUBACK", "PUBREC", "PUBREL",
                          "PUBCOMP", "SUBSCRIBE", "SUBACK", "UNSUBSCRIBE", "UNSUBACK",
                          "PINGREQ", "PINGRESP", "DISCONNECT"):
                self.generator.instantiate(version, ptype)
        self.generator.instantiate("v5.0", "AUTH")
        with self.assertRaises(Exception):
            self.generator.instantiate("v3.1.1", "AUTH")

    def test_boundary_values_appear(self) -> None:
        keep_alives = set()
        for _ in range(80):
            packet = self.generator.instantiate("v5.0", "CONNECT").packet
            keep_alives.add(packet.fields["keep_alive"])
        self.assertTrue({0, 1, 65535} & keep_alives)


class QueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.seeds = [
            Seed.create(Packet("PUBLISH", "v5.0", {"topic": f"a/{i}", "qos": 0, "payload": b""}))
            for i in range(4)
        ]

    def test_round_robin(self) -> None:
        queue = OriginalSeedQueue(self.seeds)
        first = queue.select("PUBLISH", "v5.0")
        second = queue.select("PUBLISH", "v5.0")
        self.assertIsNot(first, second)
        self.assertEqual(len(queue), 4)

    def test_high_priority_capacity_and_aging(self) -> None:
        queue = HighPriorityQueue(capacity=2, age_threshold=1)
        for i, seed in enumerate(self.seeds):
            queue.add_or_update(seed, 0.5 + i / 10)
        self.assertEqual(len(queue), 2)
        self.assertGreaterEqual(queue.evictions, 1)
        queue.age_step(set())
        queue.age_step(set())
        self.assertEqual(len(queue), 0)

    def test_scheduler_promotes_and_ages(self) -> None:
        original = OriginalSeedQueue(self.seeds)
        high = HighPriorityQueue(capacity=4, age_threshold=2)
        scheduler = SeedScheduler(original, high, explore_prob=0.5, threshold=0.2,
                                  rng=random.Random(1))
        seed, source = scheduler.select("PUBLISH", "v5.0")
        self.assertIn(source, ("exploration", "exploitation"))
        promoted = scheduler.record(seed, 0.9)
        self.assertTrue(promoted)
        self.assertEqual(len(high), 1)

    def test_probabilities_sum_to_one(self) -> None:
        feedback = FeedbackController(SMFConfig())
        for op in feedback.packet_operators:
            feedback.record_operator(op, 0.1)
        packet_probs, sequence_probs = feedback.update_probabilities()
        self.assertAlmostEqual(sum(packet_probs.values()), 1.0, places=6)
        self.assertAlmostEqual(sum(sequence_probs.values()), 1.0, places=6)


class TopicTests(unittest.TestCase):
    def test_publish_topic_has_no_wildcard_and_filter_matches(self) -> None:
        config = SMFConfig(random_seed=11)
        generator = TopicGenerator(config, random.Random(11))
        for _ in range(200):
            event = generator.generate()
            self.assertNotIn("+", event.publish_topic)
            self.assertNotIn("#", event.publish_topic)
            self.assertTrue(event.publish_topic)
            topic_filter = event.topic_filter
            if topic_filter.startswith("$share/"):
                parts = topic_filter.split("/", 2)
                topic_filter = parts[2] if len(parts) > 2 else ""
            if topic_filter.count("+") > event.depth + 3:
                continue  # intentional wildcard-abuse case: not expected to match
            if topic_filter and "#" in topic_filter.split("/") and topic_filter.split("/")[-1] != "#":
                continue  # malformed wildcard-abuse case is intentional
            self.assertTrue(topic_matches(topic_filter, event.publish_topic),
                            f"{topic_filter} !~ {event.publish_topic}")


class SyncTests(unittest.TestCase):
    def test_local_fanout(self) -> None:
        from pathlib import Path

        tmp = Path("runtime/test_sync")
        tmp.mkdir(parents=True, exist_ok=True)
        config = SMFConfig(runtime_dir=str(tmp))
        center = TopicSyncCenter(config)
        try:
            publisher = center.subscribe("publisher")
            subscriber = center.subscribe("subscriber")
            event = TopicEvent(topic_filter="a/+", publish_topic="a/b", session_id="s")
            center.publish(event)
            pub_event = publisher.get(timeout=0.5)
            sub_event = subscriber.get(timeout=0.5)
            self.assertIsNotNone(pub_event)
            self.assertIsNotNone(sub_event)
            self.assertEqual(pub_event.nonce, event.nonce)
            self.assertEqual(sub_event.nonce, event.nonce)
        finally:
            center.close()


class MutationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = SMFConfig(random_seed=3)
        self.generator = SeedGenerator(self.config)
        self.rules = RuleBase.load()
        self.mutator = PacketMutator(self.config, self.rules, rng=random.Random(3))

    def test_packet_operators_encode(self) -> None:
        base = self.generator.instantiate("v5.0", "PUBLISH")
        for operator in ("P1_boundary", "P2_dependency", "P3_properties"):
            for _ in range(20):
                result = self.mutator.mutate(base, operator)
                raw = result.packet.to_bytes()
                self.assertTrue(raw)
                self.assertEqual(result.operator, operator)

    def test_dependency_toggle_keeps_consistency(self) -> None:
        base = self.generator.instantiate("v5.0", "CONNECT")
        result = self.mutator.mutate(base, "P2_dependency")
        packet = result.packet
        if packet.fields.get("password_flag"):
            self.assertTrue(packet.fields.get("username_flag"))
            self.assertIn("password", packet.fields)
            self.assertIn("username", packet.fields)

    def test_sequence_build(self) -> None:
        markov = MarkovChain(version="v5.0", rng=random.Random(5))
        sequence = SequenceMutator(self.config, markov, self.generator, random.Random(5))
        for _ in range(10):
            result = sequence.build("v5.0", "CONNECTED")
            self.assertTrue(result.packets)
            for packet in result.packets:
                self.assertTrue(packet.to_bytes())

    def test_topic_rewrite(self) -> None:
        event = TopicEvent(topic_filter="a/+", publish_topic="a/b", session_id="s")
        packet = Packet("PUBLISH", "v5.0", {"topic": "x", "qos": 0, "payload": b""})
        rewritten = rewrite_topic(packet, event)
        self.assertEqual(rewritten.fields["topic"], "a/b")
        self.assertEqual(packet.fields["topic"], "x")

    def test_markov_reinforcement(self) -> None:
        markov = MarkovChain(version="v5.0", rng=random.Random(5))
        before = markov.transitions["SUBSCRIBED"][("SUBSCRIBED", "SUBSCRIBE")]
        markov.reinforce("SUBSCRIBED", "SUBSCRIBE", 0.9)
        after = markov.transitions["SUBSCRIBED"][("SUBSCRIBED", "SUBSCRIBE")]
        self.assertGreater(after, before)
        self.assertAlmostEqual(sum(markov.transitions["SUBSCRIBED"].values()), 1.0, places=6)


if __name__ == "__main__":
    unittest.main()
