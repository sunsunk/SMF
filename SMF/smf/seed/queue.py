"""Two-level seed queue and adaptive scheduler."""

from __future__ import annotations

import copy
import random
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Iterable

from smf.model import Seed


class OriginalSeedQueue:
    """Round-robin queue of the initial corpus, partitioned by type/version."""

    def __init__(self, seeds: Iterable[Seed] = ()) -> None:
        self._queues: dict[tuple[str, str], deque[Seed]] = defaultdict(deque)
        self._all: deque[Seed] = deque()
        for seed in seeds:
            self.add(seed)

    def add(self, seed: Seed) -> None:
        self._queues[(seed.version, seed.packet_type)].append(seed)
        self._all.append(seed)

    def extend(self, seeds: Iterable[Seed]) -> None:
        for seed in seeds:
            self.add(seed)

    def select(self, packet_type: str, version: str) -> Seed | None:
        key = (version, packet_type)
        queue = self._queues.get(key)
        if queue:
            seed = queue.popleft()
            queue.append(seed)
            return seed
        # fall back to any seed of the requested version
        candidates = [q for (v, _t), q in self._queues.items() if v == version and q]
        if candidates:
            queue = candidates[0]
            seed = queue.popleft()
            queue.append(seed)
            return seed
        if self._all:
            seed = self._all.popleft()
            self._all.append(seed)
            return seed
        return None

    def types(self, version: str | None = None) -> list[str]:
        return sorted({t for (v, t), q in self._queues.items() if q and (version is None or v == version)})

    def __len__(self) -> int:
        return sum(len(q) for q in self._queues.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": len(self),
            "by_type": {
                f"{v}/{t}": len(q) for (v, t), q in sorted(self._queues.items()) if q
            },
        }


class HighPriorityQueue:
    """Score-weighted queue with capacity limit and aging."""

    def __init__(self, capacity: int = 64, age_threshold: int = 3) -> None:
        self.capacity = capacity
        self.age_threshold = age_threshold
        self.items: dict[str, Seed] = {}
        self.promotions = 0
        self.evictions = 0
        self.aged_out = 0

    def add_or_update(self, seed: Seed, score: float) -> bool:
        existing = self.items.get(seed.seed_id)
        if existing is not None:
            existing.score = max(existing.score, score)
            existing.history.append(score)
            existing.unused_count = 0
            existing.hits += 1
            return False
        clone = copy.deepcopy(seed)
        clone.score = score
        clone.history = [score]
        clone.unused_count = 0
        clone.hits = 1
        self.items[clone.seed_id] = clone
        self.promotions += 1
        if len(self.items) > self.capacity:
            victim = min(self.items.values(), key=lambda s: s.score)
            self.items.pop(victim.seed_id, None)
            self.evictions += 1
        return True

    def select(self, packet_type: str, version: str, rng: random.Random) -> Seed | None:
        candidates = [
            s for s in self.items.values()
            if s.packet_type == packet_type and s.version == version
        ]
        if not candidates:
            candidates = [s for s in self.items.values() if s.version == version]
        if not candidates:
            return None
        weights = [max(s.score, 1e-6) for s in candidates]
        chosen = rng.choices(candidates, weights=weights, k=1)[0]
        chosen.unused_count = 0
        chosen.hits += 1
        return chosen

    def age_step(self, selected_ids: set[str] | None = None) -> None:
        selected_ids = selected_ids or set()
        for seed in list(self.items.values()):
            if seed.seed_id in selected_ids:
                seed.unused_count = 0
            else:
                seed.unused_count += 1
        for seed in list(self.items.values()):
            if seed.unused_count > self.age_threshold:
                self.items.pop(seed.seed_id, None)
                self.aged_out += 1

    def __len__(self) -> int:
        return len(self.items)

    def snapshot(self, limit: int = 10) -> list[dict[str, Any]]:
        ordered = sorted(self.items.values(), key=lambda s: s.score, reverse=True)
        return [s.to_dict(include_bytes=False) for s in ordered[:limit]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "size": len(self),
            "capacity": self.capacity,
            "promotions": self.promotions,
            "evictions": self.evictions,
            "aged_out": self.aged_out,
            "top": self.snapshot(10),
        }


@dataclass
class SchedulerStats:
    rounds: int = 0
    exploration: int = 0
    exploitation: int = 0
    promotions: int = 0
    aged_out: int = 0
    scores: list[float] = field(default_factory=list)

    @property
    def avg_score(self) -> float:
        return sum(self.scores) / len(self.scores) if self.scores else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "rounds": self.rounds,
            "exploration": self.exploration,
            "exploitation": self.exploitation,
            "promotions": self.promotions,
            "aged_out": self.aged_out,
            "avg_score": round(self.avg_score, 6),
            "max_score": round(max(self.scores), 6) if self.scores else 0.0,
        }


class SeedScheduler:
    def __init__(
        self,
        original: OriginalSeedQueue,
        high: HighPriorityQueue | None = None,
        explore_prob: float = 0.40,
        threshold: float = 0.25,
        rng: random.Random | None = None,
    ) -> None:
        self.original = original
        self.high = high if high is not None else HighPriorityQueue()
        self.explore_prob = explore_prob
        self.threshold = threshold
        self.rng = rng or random.Random()
        self.stats = SchedulerStats()

    def select(self, packet_type: str, version: str) -> tuple[Seed | None, str]:
        """Select a seed using exploration vs exploitation."""
        r = self.rng.random()
        if r < self.explore_prob or len(self.high) == 0:
            seed = self.original.select(packet_type, version)
            self.stats.exploration += 1
            return seed, "exploration"
        seed = self.high.select(packet_type, version, self.rng)
        if seed is None:
            seed = self.original.select(packet_type, version)
            self.stats.exploration += 1
            return seed, "exploration"
        self.stats.exploitation += 1
        return seed, "exploitation"

    def record(self, executed: Seed, score: float, *, selected_id: str | None = None) -> bool:
        """Record execution feedback and update queue membership. Returns True if promoted."""
        self.stats.rounds += 1
        self.stats.scores.append(score)
        promoted = False
        if score > self.threshold:
            promoted = self.high.add_or_update(executed, score)
            if promoted:
                self.stats.promotions += 1
        selected_ids = {executed.seed_id}
        if selected_id:
            selected_ids.add(selected_id)
        before = len(self.high)
        self.high.age_step(selected_ids)
        self.stats.aged_out += max(0, before - len(self.high))
        return promoted

    def maybe_promote(self, executed: Seed, score: float) -> bool:
        """Promote without touching aging counters (used after confirmation)."""
        if score <= self.threshold:
            return False
        promoted = self.high.add_or_update(executed, score)
        if promoted:
            self.stats.promotions += 1
        return promoted

    def snapshot(self) -> dict[str, Any]:
        return {
            "stats": self.stats.to_dict(),
            "original": self.original.to_dict(),
            "high": self.high.to_dict(),
        }
