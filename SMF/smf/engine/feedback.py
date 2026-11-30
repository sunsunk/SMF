"""Resource-impact quantification and feedback-driven adaptation."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

from smf.config import SMFConfig
from smf.engine.monitor import ResourceMonitor
from smf.model import ResourceDelta, ResourceSnapshot


@dataclass
class OperatorStats:
    scores: deque[float] = field(default_factory=lambda: deque(maxlen=20))
    uses: int = 0

    @property
    def efficiency(self) -> float:
        return sum(self.scores) / len(self.scores) if self.scores else 0.0


class FeedbackController:
    """Computes operator efficiencies and adaptive probabilities, plus per-state resource signals."""

    def __init__(self, config: SMFConfig | None = None, monitor: ResourceMonitor | None = None) -> None:
        self.config = config or SMFConfig()
        self.monitor = monitor
        self.packet_operators = ("P1_boundary", "P2_dependency", "P3_properties")
        self.sequence_operators = ("P4_transition", "P5_violation")
        self.stats: dict[str, OperatorStats] = {
            name: OperatorStats(deque(maxlen=self.config.operator_window))
            for name in self.packet_operators + self.sequence_operators
        }
        self.packet_probs: dict[str, float] = {
            "P1_boundary": self.config.p1_boundary,
            "P2_dependency": self.config.p2_dependency,
            "P3_properties": self.config.p3_properties,
        }
        self.sequence_probs: dict[str, float] = {
            "P4_transition": self.config.p4_transition,
            "P5_violation": self.config.p5_violation,
        }
        self.state_scores: dict[str, deque[float]] = defaultdict(
            lambda: deque(maxlen=self.config.operator_window)
        )
        self.state_boosts: dict[str, float] = defaultdict(float)
        self.scores: list[float] = []
        self.promoted = 0

    # ------------------------------------------------------------------
    def delta(self, before: ResourceSnapshot, after: ResourceSnapshot) -> ResourceDelta:
        assert self.monitor is not None
        return self.monitor.delta(before, after)

    def score(self, before: ResourceSnapshot, after: ResourceSnapshot) -> float:
        delta = self.delta(before, after)
        self.scores.append(delta.score)
        return delta.score

    # ------------------------------------------------------------------
    def record_score(self, score: float) -> None:
        self.scores.append(score)

    def record_operator(self, operator: str, score: float) -> None:
        if operator in self.stats:
            self.stats[operator].scores.append(score)
            self.stats[operator].uses += 1

    def record_state(self, state: str, score: float) -> None:
        self.state_scores[state].append(score)
        # Exponential moving average boost, capped to avoid runaway self-loops.
        current = self.state_boosts[state]
        self.state_boosts[state] = min(1.0, 0.8 * current + 0.2 * score)

    def state_signal(self, state: str) -> float:
        return self.state_boosts.get(state, 0.0)

    # ------------------------------------------------------------------
    def update_probabilities(self) -> tuple[dict[str, float], dict[str, float]]:
        self.packet_probs = self._update(self.packet_probs)
        self.sequence_probs = self._update(self.sequence_probs)
        return self.packet_probs, self.sequence_probs

    def _update(self, probabilities: dict[str, float]) -> dict[str, float]:
        eps = self.config.epsilon
        eta = self.config.learning_rate
        efficiencies = {name: self.stats[name].efficiency for name in probabilities}
        denom = sum(value + eps for value in efficiencies.values())
        if denom <= 0:
            return dict(probabilities)
        updated = {}
        for name, old in probabilities.items():
            target = (efficiencies[name] + eps) / denom
            value = (1 - eta) * old + eta * target
            updated[name] = max(eps * 0.1, value)
        total = sum(updated.values())
        if total <= 0:
            return dict(probabilities)
        return {name: value / total for name, value in updated.items()}

    def pick_packet_operator(self, rng) -> str:
        names = list(self.packet_probs)
        weights = [self.packet_probs[n] for n in names]
        return rng.choices(names, weights=weights, k=1)[0]

    def pick_sequence_operator(self, rng) -> str:
        names = list(self.sequence_probs)
        weights = [self.sequence_probs[n] for n in names]
        return rng.choices(names, weights=weights, k=1)[0]

    # ------------------------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        return {
            "packet_probs": {k: round(v, 4) for k, v in self.packet_probs.items()},
            "sequence_probs": {k: round(v, 4) for k, v in self.sequence_probs.items()},
            "operator_efficiency": {
                name: round(stat.efficiency, 4) for name, stat in self.stats.items()
            },
            "operator_uses": {name: stat.uses for name, stat in self.stats.items()},
            "state_boosts": {k: round(v, 4) for k, v in self.state_boosts.items()},
            "avg_score": round(sum(self.scores) / len(self.scores), 6) if self.scores else 0.0,
            "max_score": round(max(self.scores), 6) if self.scores else 0.0,
            "scores": [round(s, 6) for s in self.scores[-200:]],
        }
