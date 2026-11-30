"""Dual-end collaborative fuzzing engine."""

from __future__ import annotations

import logging
import random
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from smf.config import SMFConfig
from smf.engine.agents import DualEndAgents
from smf.engine.feedback import FeedbackController
from smf.engine.markov import MarkovChain
from smf.engine.monitor import ResourceMonitor
from smf.engine.mutation import PacketMutator, SequenceMutator, rewrite_topic
from smf.engine.sync import TopicSyncCenter
from smf.engine.topic import TopicGenerator
from smf.knowledge.rules import RuleBase
from smf.knowledge.templates import TemplateStore
from smf.model import ExecutionPlan, ExecutionResult, Packet, ResourceSnapshot, Seed, TopicEvent
from smf.seed.generator import SeedGenerator
from smf.seed.queue import HighPriorityQueue, OriginalSeedQueue, SeedScheduler


@dataclass
class Anomaly:
    kind: str
    iteration: int
    seed_id: str | None
    operator: str
    score: float
    detail: str
    plan: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "iteration": self.iteration,
            "seed_id": self.seed_id,
            "operator": self.operator,
            "score": round(self.score, 6),
            "detail": self.detail,
            "plan": self.plan,
        }


class FuzzEngine:
    def __init__(
        self,
        config: SMFConfig | None = None,
        *,
        rules: RuleBase | None = None,
        templates: TemplateStore | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config or SMFConfig()
        self.log = logger or logging.getLogger("smf")
        self.rng = random.Random(self.config.random_seed)
        self.rules = rules or RuleBase.load()
        self.templates = templates or TemplateStore.load()
        self.generator = SeedGenerator(self.config, self.templates, self.rules, self.rng)
        self.topic_generator = TopicGenerator(self.config, self.rng)
        self.monitor = ResourceMonitor(self.config)
        self.feedback = FeedbackController(self.config, self.monitor)
        self.markov = MarkovChain(version=self.config.version, rng=self.rng)
        self.packet_mutator = PacketMutator(self.config, self.rules, self.templates, self.rng)
        self.sequence_mutator = SequenceMutator(self.config, self.markov, self.generator, self.rng)
        self.sync = TopicSyncCenter(self.config)
        self.agents = DualEndAgents(self.config)
        self.publisher_channel = self.sync.subscribe("publisher")
        self.subscriber_channel = self.sync.subscribe("subscriber")

        corpus = self.generator.generate_corpus(self.config.version, self.config.seeds_per_packet)
        self.original_queue = OriginalSeedQueue(corpus)
        self.high_queue = HighPriorityQueue(
            capacity=self.config.max_high_queue,
            age_threshold=self.config.age_threshold,
        )
        self.scheduler = SeedScheduler(
            self.original_queue,
            self.high_queue,
            explore_prob=self.config.explore_prob,
            threshold=self.config.high_threshold,
            rng=self.rng,
        )

        self.started_at: float | None = None
        self.iterations = 0
        self.records: list[dict[str, Any]] = []
        self.anomalies: list[Anomaly] = []
        self.operator_counts: dict[str, int] = {}
        self.scenario_counts: dict[str, int] = {}
        self.response_signatures: set[str] = set()
        self.new_signatures = 0
        self.top_scores: list[dict[str, Any]] = []
        self.best_score = 0.0
        self.current_state = "CONNECTED"
        self.stopped_reason = ""
        self.crashed = False
        self.setup_ok = False
        self._seen_plan_signatures: set[str] = set()

    # ------------------------------------------------------------------
    def prepare(self) -> bool:
        self.log.info("seed corpus: %d seeds (%s)", len(self.original_queue), self.config.version)
        self.log.info("topic sync: %s", self.sync.info())
        if not self.agents.setup():
            self.log.error("cannot connect to broker %s:%s: %s",
                           self.config.host, self.config.port, self.agents.last_setup_error)
            return False
        self.setup_ok = True
        self.log.info("dual-end agents connected to %s:%s", self.config.host, self.config.port)
        return True

    # ------------------------------------------------------------------
    def run(self, iterations: int | None = None, duration_s: float | None = None) -> dict[str, Any]:
        if not self.setup_ok and not self.prepare():
            self.stopped_reason = "setup_failed"
            return self.summary()
        limit = iterations if iterations is not None else self.config.iterations
        deadline = time.time() + duration_s if duration_s else None
        if duration_s is None and self.config.duration_s:
            deadline = time.time() + self.config.duration_s
        self.started_at = time.time()

        index = 0
        while index < limit:
            if deadline is not None and time.time() >= deadline:
                self.stopped_reason = "duration_reached"
                break
            index += 1
            try:
                self._one_round(index)
            except KeyboardInterrupt:
                self.stopped_reason = "interrupted"
                break
            except Exception as exc:  # keep a long campaign alive
                self.log.exception("round %d failed: %s", index, exc)
                self.anomalies.append(Anomaly(
                    kind="engine_error", iteration=index, seed_id=None, operator="",
                    score=0.0, detail=str(exc),
                ))
            if self.crashed:
                self.stopped_reason = "broker_crashed"
                break
            if index % 20 == 0:
                self.log.info(
                    "progress %d/%d  avg_score=%.3f  high_queue=%d  anomalies=%d",
                    index, limit,
                    sum(self.feedback.scores) / max(1, len(self.feedback.scores)),
                    len(self.high_queue), len(self.anomalies),
                )
        self.iterations = index
        if not self.stopped_reason:
            self.stopped_reason = "completed"
        self.close()
        return self.summary()

    def close(self) -> None:
        try:
            self.agents.close()
        except Exception:
            pass
        try:
            self.sync.close()
        except Exception:
            pass

    # ------------------------------------------------------------------
    def _one_round(self, index: int) -> None:
        event = self.topic_generator.generate()
        self.sync.publish(event)
        # Both ends receive the topic through their own synchronization
        # channels (Redis pub/sub or the local bus), not through a shared
        # variable.
        pub_event = self.publisher_channel.get(timeout=0.5)
        sub_event = self.subscriber_channel.get(timeout=0.5)
        if pub_event is None or sub_event is None:
            self.anomalies.append(Anomaly(
                kind="sync_timeout", iteration=index, seed_id=None, operator="",
                score=0.0, detail="topic synchronization channel timed out",
            ))
        elif pub_event.nonce != sub_event.nonce:
            self.anomalies.append(Anomaly(
                kind="sync_mismatch", iteration=index, seed_id=None, operator="",
                score=0.0, detail=f"publisher={pub_event.nonce} subscriber={sub_event.nonce}",
            ))
        synchronized = pub_event or sub_event or event
        plan, executed_seed, operator, scenario = self._build_plan(synchronized)
        before = self.monitor.snapshot()
        started = time.time()
        result = self.agents.execute(plan)
        after = self.monitor.snapshot()
        delta = self.monitor.delta(before, after)
        score = delta.score
        confirmed = True

        # Re-run high-score cases before promotion to filter transient noise.
        if (
            self.config.confirm_high_priority
            and score >= self.config.high_threshold
            and not self.crashed
        ):
            scores = [score]
            for _ in range(max(0, self.config.confirm_times - 1)):
                replay_before = self.monitor.snapshot()
                replay = self.agents.execute(plan.clone())
                replay_after = self.monitor.snapshot()
                scores.append(self.monitor.delta(replay_before, replay_after).score)
                result.errors.extend(replay.errors)
            confirmed = all(s >= self.config.high_threshold for s in scores)
            score = sum(scores) / len(scores)
            if not confirmed:
                self.log.debug("score %.3f not confirmed across %s", score, scores)

        if not after.alive and before.alive:
            self.crashed = True
            score = 1.0
            self.anomalies.append(Anomaly(
                kind="crash", iteration=index, seed_id=executed_seed.seed_id,
                operator=operator, score=score,
                detail=f"broker pid {self.monitor.pid} disappeared during execution",
                plan=plan.to_dict(),
            ))

        self.feedback.record_score(score)
        self.feedback.record_operator(operator, score)
        self.feedback.record_state(self.current_state, score)
        packet_type = plan.publisher_packets[-1].packet_type if plan.publisher_packets else ""
        self.markov.reinforce(self.current_state, packet_type, score)
        self.feedback.update_probabilities()
        promoted = False
        if confirmed:
            promoted = self.scheduler.record(
                executed_seed, score, selected_id=plan.primary_seed_id
            )

        signature = result.signature()
        novel = signature not in self.response_signatures
        if novel:
            self.response_signatures.add(signature)
            self.new_signatures += 1

        if confirmed and score >= self.config.high_threshold and not self.crashed:
            better = score > self.best_score + 1e-9
            already_reported = any(a.kind == "resource" for a in self.anomalies)
            if better or not already_reported:
                self.anomalies.append(Anomaly(
                    kind="resource", iteration=index, seed_id=executed_seed.seed_id,
                    operator=operator, score=score,
                    detail=(
                        f"mem +{delta.mem_bytes}B, fd +{delta.fd}, cpu {delta.cpu_ratio:.2%}; "
                        f"{'promoted' if promoted else 'confirmed'}"
                    ),
                    plan=plan.to_dict(),
                ))
            self.best_score = max(self.best_score, score)
        if result.errors:
            self.anomalies.append(Anomaly(
                kind="transport", iteration=index, seed_id=executed_seed.seed_id,
                operator=operator, score=score,
                detail="; ".join(result.errors[:3]), plan=plan.to_dict(),
            ))
        elif result.connection_closed and plan.connect_publisher:
            expected_disconnect = bool(
                plan.publisher_packets
                and plan.publisher_packets[-1].packet_type == "DISCONNECT"
            )
            if not expected_disconnect:
                self.anomalies.append(Anomaly(
                    kind="connection_closed", iteration=index, seed_id=executed_seed.seed_id,
                    operator=operator, score=score,
                    detail="broker closed the publisher connection",
                    plan=plan.to_dict(),
                ))
        elif result.timed_out and plan.expected_delivery:
            self.anomalies.append(Anomaly(
                kind="delivery_timeout", iteration=index, seed_id=executed_seed.seed_id,
                operator=operator, score=score,
                detail="no PUBLISH delivery observed within the observation window",
                plan=plan.to_dict(),
            ))

        self.operator_counts[operator] = self.operator_counts.get(operator, 0) + 1
        self.scenario_counts[scenario] = self.scenario_counts.get(scenario, 0) + 1
        self.top_scores.append({
            "iteration": index,
            "score": round(score, 6),
            "scenario": scenario,
            "operator": operator,
            "seed_id": executed_seed.seed_id,
            "delta": delta.to_dict(),
            "delivered": result.delivered,
            "signature": signature,
            "confirmed": confirmed,
            "hex": executed_seed.packet.hex()[:512],
        })
        self.top_scores = sorted(self.top_scores, key=lambda item: item["score"], reverse=True)[:20]
        self.records.append({
            "iteration": index,
            "timestamp": time.time(),
            "topic": event.to_dict(),
            "scenario": scenario,
            "operator": operator,
            "seed_id": executed_seed.seed_id,
            "base_seed_id": plan.primary_seed_id,
            "score": round(score, 6),
            "delta": delta.to_dict(),
            "sent": result.sent_packets,
            "responses": result.responses[:10],
            "delivered": result.delivered,
            "expected_delivery": plan.expected_delivery,
            "errors": result.errors,
            "elapsed_s": round(time.time() - started, 4),
            "promoted": promoted,
            "new_signature": novel,
        })
        if len(self.records) > 2000:
            del self.records[:500]

        if self.config.verbose:
            self.log.info(
                "iter %d %s/%s score=%.3f delivered=%d topic=%s",
                index, scenario, operator, score, result.delivered, event.topic_filter,
            )

    # ------------------------------------------------------------------
    def _build_plan(self, event: TopicEvent) -> tuple[ExecutionPlan, Seed, str, str]:
        x2 = self.rng.random() < self.config.packet_mutation_prob
        # If the packet-level branch was drawn, scenario still decides whether
        # the mutated packet is a PUBLISH or a SUBSCRIBE.
        scenario = self.rng.choices(
            ["publish", "subscribe", "sequence"],
            weights=[0.55, 0.20, 0.25],
            k=1,
        )[0]
        if not x2:
            scenario = "sequence"

        if scenario == "publish":
            base = self.scheduler.select("PUBLISH", self.config.version)[0]
            if base is None:
                base = self.generator.instantiate(self.config.version, "PUBLISH")
            packet = base.packet.clone()
            packet = rewrite_topic(packet, event)
            temporary = Seed.create(packet, source="mutation")
            operator = self.feedback.pick_packet_operator(self.rng)
            mutated = self.packet_mutator.mutate(temporary, operator)
            plan = ExecutionPlan(
                scenario="publish",
                topic=event,
                subscriber_filters=[event.topic_filter],
                publisher_packets=[mutated.packet],
                primary_seed_id=base.seed_id,
                operator=mutated.operator,
                expected_delivery=True,
            )
            self.current_state = "SUBSCRIBED"
            return plan, Seed.create(mutated.packet, source="mutation", tags=[mutated.operator]), mutated.operator, scenario

        if scenario == "subscribe":
            base = self.scheduler.select("SUBSCRIBE", self.config.version)[0]
            if base is None:
                base = self.generator.instantiate(self.config.version, "SUBSCRIBE")
            packet = base.packet.clone()
            packet = rewrite_topic(packet, event)
            temporary = Seed.create(packet, source="mutation")
            operator = self.feedback.pick_packet_operator(self.rng)
            if operator == "P3_properties" and self.config.version != "v5.0":
                operator = "P1_boundary"
            mutated = self.packet_mutator.mutate(temporary, operator)
            baseline = self.generator.instantiate(self.config.version, "PUBLISH").packet
            baseline.fields["topic"] = event.publish_topic
            baseline.fields["qos"] = 1
            baseline.fields["packet_id"] = self.rng.randint(1, 65535)
            plan = ExecutionPlan(
                scenario="subscribe",
                topic=event,
                subscriber_packets=[mutated.packet],
                publisher_packets=[baseline],
                primary_seed_id=base.seed_id,
                operator=mutated.operator,
                expected_delivery=True,
            )
            self.current_state = "SUBSCRIBED"
            return plan, Seed.create(mutated.packet, source="mutation", tags=[mutated.operator]), mutated.operator, scenario

        # sequence / violation
        base = self.scheduler.select("PUBLISH", self.config.version)[0]
        if base is None:
            base = self.generator.instantiate(self.config.version, "PUBLISH")
        operator = self.feedback.pick_sequence_operator(self.rng)
        sequence = self.sequence_mutator.build(self.config.version, self.current_state, operator)
        for i, packet in enumerate(sequence.packets):
            sequence.packets[i] = rewrite_topic(packet, event)
        connect_publisher = sequence.violation_mode != "skip"
        plan = ExecutionPlan(
            scenario="sequence",
            topic=event,
            subscriber_filters=[event.topic_filter],
            publisher_packets=sequence.packets,
            connect_publisher=connect_publisher,
            primary_seed_id=base.seed_id,
            operator=sequence.operator,
            expected_delivery="PUBLISH" in [p.packet_type for p in sequence.packets],
        )
        self.current_state = "SUBSCRIBED"
        return plan, Seed.create(
            sequence.packets[-1] if sequence.packets else base.packet,
            source="mutation",
            tags=[sequence.operator],
        ), sequence.operator, scenario

    # ------------------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        elapsed = time.time() - (self.started_at or time.time())
        expected = [r for r in self.records if r.get("expected_delivery")]
        delivery_rounds = sum(1 for r in expected if r.get("delivered"))
        delivered_messages = sum(int(r.get("delivered", 0)) for r in self.records)
        return {
            "config": self.config.to_dict(),
            "target": {
                "host": self.config.host,
                "port": self.config.port,
                "pid": self.monitor.pid,
                "monitor": self.monitor.info(),
                "agents": self.agents.info(),
            },
            "started_at": self.started_at,
            "elapsed_s": round(elapsed, 3),
            "iterations": self.iterations,
            "stopped_reason": self.stopped_reason,
            "corpus": {
                "size": len(self.original_queue),
                "types": self.original_queue.types(),
            },
            "operator_counts": self.operator_counts,
            "scenario_counts": self.scenario_counts,
            "scheduler": self.scheduler.snapshot(),
            "feedback": self.feedback.snapshot(),
            "markov": self.markov.to_dict(),
            "sync": self.sync.info(),
            "response_signatures": len(self.response_signatures),
            "new_signatures": self.new_signatures,
            "delivery_rounds": delivery_rounds,
            "expected_delivery_rounds": len(expected),
            "delivered_messages": delivered_messages,
            "delivery_rate": round(delivery_rounds / max(1, len(expected)), 4),
            "anomalies": [a.to_dict() for a in self.anomalies[-200:]],
            "top_scores": self.top_scores,
            "records": self.records[-200:],
            "generated_at": datetime.now().isoformat(timespec="seconds"),
        }
