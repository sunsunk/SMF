"""Random MQTT topic generator.

A PUBLISH topic must not contain wildcards, so the generator produces a
concrete ``publish_topic`` and a matching ``topic_filter`` that may contain
``+`` / ``#``.
"""

from __future__ import annotations

import random
import string
import uuid

from smf.config import SMFConfig
from smf.model import TopicEvent


ALNUM = string.ascii_lowercase + string.digits
TOPIC_CHARS = string.ascii_lowercase + string.digits + "_-"


class TopicGenerator:
    def __init__(self, config: SMFConfig | None = None, rng: random.Random | None = None) -> None:
        self.config = config or SMFConfig()
        self.rng = rng or random.Random(self.config.random_seed)

    def _level(self, allow_empty: bool = True) -> str:
        r = self.rng.random()
        if allow_empty and r < 0.06:
            return ""
        if r < 0.12:
            return "sensor" if self.rng.random() < 0.5 else "room"
        if r < 0.16:
            return "A" * self.rng.choice([16, 64, 255])
        if r < 0.20:
            return "设备" + str(self.rng.randint(1, 99))
        return "".join(self.rng.choice(TOPIC_CHARS) for _ in range(self.rng.randint(1, 10)))

    def generate(self) -> TopicEvent:
        depth = self.rng.randint(self.config.topic_min_depth, self.config.topic_max_depth)
        levels = [self._level() for _ in range(depth)]

        # Edge cases: leading slash, empty levels, $SYS.
        if self.rng.random() < 0.08:
            levels.insert(0, "")
        if self.rng.random() < 0.05:
            levels[0] = "$SYS"
        publish_topic = "/".join(levels)
        if not publish_topic:
            publish_topic = "smf/default"
            levels = ["smf", "default"]

        # Build the filter on the same concrete levels so that it is guaranteed
        # to match the published topic.
        filter_levels = list(levels)
        wildcard = False
        for i in range(len(filter_levels)):
            r = self.rng.random()
            if r < self.config.topic_p_sharp:
                filter_levels[i:] = ["#"]
                wildcard = True
                break
            if r < self.config.topic_p_sharp + self.config.topic_p_plus:
                filter_levels[i] = "+"
                wildcard = True
        topic_filter = "/".join(filter_levels) or "#"
        if levels and levels[0].startswith("$"):
            # MQTT wildcards do not match topics beginning with '$'
            if len(filter_levels) == 1 and depth > 1:
                filter_levels.append("#")
            filter_levels[0] = levels[0]
            topic_filter = "/".join(filter_levels)
        if not wildcard and self.rng.random() < 0.10:
            # occasional wildcard-abuse case (also related to CVE-2024-48080)
            if not (levels and levels[0].startswith("$")):
                topic_filter = "/".join(["+"] * min(12, depth + 4)) + "/#"
                wildcard = True
        elif self.rng.random() < 0.06:
            group = "g" + "".join(self.rng.choice(ALNUM) for _ in range(3))
            topic_filter = f"$share/{group}/{topic_filter}"
            wildcard = True

        return TopicEvent(
            topic_filter=topic_filter,
            publish_topic=publish_topic,
            session_id=self.config.sync_session,
            depth=depth,
            wildcard=wildcard,
            nonce=uuid.uuid4().hex[:8],
        )

    def generate_many(self, count: int) -> list[TopicEvent]:
        return [self.generate() for _ in range(count)]
