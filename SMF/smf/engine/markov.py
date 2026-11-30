"""Markov-chain session model used by sequence-level mutation.

States cover connection establishment, subscription activation, QoS 1/2
confirmation and disconnection.  Each transition emits one MQTT control packet
type.  Resource feedback raises the weight of the transition that produced the
observed load (for example SUBSCRIBE -> SUBSCRIBE).
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any


STATES = [
    "DISCONNECTED",
    "CONNECTED",
    "SUBSCRIBED",
    "PUBLISHING",
    "QOS1_WAIT",
    "QOS2_WAIT_REC",
    "QOS2_WAIT_COMP",
    "CLOSING",
]

# (next_state, packet_type): weight
DEFAULT_TRANSITIONS: dict[str, dict[tuple[str, str], float]] = {
    "DISCONNECTED": {
        ("CONNECTED", "CONNECT"): 0.95,
        ("PUBLISHING", "PUBLISH"): 0.05,  # state-skip violation
    },
    "CONNECTED": {
        ("SUBSCRIBED", "SUBSCRIBE"): 0.30,
        ("PUBLISHING", "PUBLISH"): 0.35,
        ("CONNECTED", "PINGREQ"): 0.10,
        ("CLOSING", "DISCONNECT"): 0.10,
        ("CONNECTED", "AUTH"): 0.15,
    },
    "SUBSCRIBED": {
        ("PUBLISHING", "PUBLISH"): 0.45,
        ("SUBSCRIBED", "SUBSCRIBE"): 0.20,
        ("CONNECTED", "UNSUBSCRIBE"): 0.10,
        ("SUBSCRIBED", "PINGREQ"): 0.10,
        ("CLOSING", "DISCONNECT"): 0.15,
    },
    "PUBLISHING": {
        ("CONNECTED", "PUBACK"): 0.20,
        ("QOS2_WAIT_REC", "PUBREC"): 0.25,
        ("CONNECTED", "PUBCOMP"): 0.10,
        ("CONNECTED", "PINGREQ"): 0.15,
        ("PUBLISHING", "PUBLISH"): 0.20,
        ("CLOSING", "DISCONNECT"): 0.10,
    },
    "QOS1_WAIT": {
        ("CONNECTED", "PUBACK"): 0.70,
        ("CLOSING", "DISCONNECT"): 0.20,
        ("QOS1_WAIT", "PINGREQ"): 0.10,
    },
    "QOS2_WAIT_REC": {
        ("QOS2_WAIT_COMP", "PUBREL"): 0.60,
        ("CLOSING", "DISCONNECT"): 0.20,
        ("QOS2_WAIT_REC", "PINGREQ"): 0.20,
    },
    "QOS2_WAIT_COMP": {
        ("CONNECTED", "PUBCOMP"): 0.70,
        ("CLOSING", "DISCONNECT"): 0.20,
        ("QOS2_WAIT_COMP", "PINGREQ"): 0.10,
    },
    "CLOSING": {
        ("CONNECTED", "CONNECT"): 0.80,
        ("DISCONNECTED", "DISCONNECT"): 0.20,
    },
}

PACKET_AFTER_STATE = {
    "CONNECT": "CONNECTED",
    "SUBSCRIBE": "SUBSCRIBED",
    "UNSUBSCRIBE": "CONNECTED",
    "PUBLISH": "PUBLISHING",
    "PUBACK": "CONNECTED",
    "PUBREC": "QOS2_WAIT_REC",
    "PUBREL": "QOS2_WAIT_COMP",
    "PUBCOMP": "CONNECTED",
    "PINGREQ": None,
    "DISCONNECT": "CLOSING",
    "AUTH": None,
}

VIOLATION_PACKETS = ["PUBLISH", "PUBACK", "PUBREC", "PUBREL", "PUBCOMP", "SUBSCRIBE",
                     "UNSUBSCRIBE", "PINGREQ", "DISCONNECT", "AUTH"]


@dataclass
class MarkovChain:
    version: str = "v5.0"
    rng: random.Random = field(default_factory=random.Random)
    transitions: dict[str, dict[tuple[str, str], float]] = field(default_factory=dict)
    original: dict[str, dict[tuple[str, str], float]] = field(default_factory=dict)
    reinforcements: int = 0

    def __post_init__(self) -> None:
        source = DEFAULT_TRANSITIONS if not self.transitions else self.transitions
        self.transitions = {state: dict(row) for state, row in source.items()}
        self.original = {state: dict(row) for state, row in source.items()}
        if self.version != "v5.0":
            for state, row in self.transitions.items():
                for key in list(row):
                    if key[1] == "AUTH":
                        row.pop(key)
                self._normalise(state)

    def _normalise(self, state: str) -> None:
        row = self.transitions.get(state, {})
        total = sum(row.values())
        if total > 0:
            self.transitions[state] = {key: value / total for key, value in row.items()}

    def row(self, state: str) -> dict[tuple[str, str], float]:
        if state not in self.transitions or not self.transitions[state]:
            state = "CONNECTED"
        return self.transitions[state]

    def select(self, state: str) -> tuple[str, str]:
        row = self.row(state)
        keys = list(row)
        weights = [row[k] for k in keys]
        return self.rng.choices(keys, weights=weights, k=1)[0]

    def state_after(self, current: str, packet_type: str) -> str:
        after = PACKET_AFTER_STATE.get(packet_type)
        if after == "CONNECTED" and current == "CONNECTED":
            return current
        return after or current

    def reinforce(self, state: str, packet_type: str, score: float) -> None:
        """Increase the weight of the transition that emitted ``packet_type``."""
        if score <= 0 or state not in self.transitions:
            return
        row = self.transitions[state]
        matches = [key for key in row if key[1] == packet_type]
        if not matches:
            return
        boost = min(0.8, 0.5 * score)
        for key in matches:
            row[key] = row[key] * (1.0 + boost) + boost * 0.05
        self._normalise(state)
        self.reinforcements += 1

    def violation(self, current: str, mode: str | None = None) -> tuple[str, str] | tuple[str, list[str]]:
        """Return a state-violating action.

        ``skip`` -> (state, packet_type)
        ``reorder`` -> (state, [packet types])
        ``inject`` -> (state, packet_type)
        """
        mode = mode or self.rng.choices(["skip", "reorder", "inject"], weights=[0.34, 0.33, 0.33])[0]
        if mode == "skip":
            packet = self.rng.choice(["PUBLISH", "SUBSCRIBE", "UNSUBSCRIBE", "PINGREQ"])
            return "DISCONNECTED", packet
        if mode == "reorder":
            order = ["PUBREL", "PUBCOMP", "PUBREC"]
            if self.rng.random() < 0.5:
                order = ["PUBCOMP", "PUBREL", "PUBREC"]
            return current, order
        packet = self.rng.choice(VIOLATION_PACKETS)
        return self.state_after(current, packet), packet

    def sequence(self, current: str, length: int) -> list[tuple[str, str]]:
        result = []
        state = current
        for _ in range(max(1, length)):
            next_state, packet_type = self.select(state)
            result.append((next_state, packet_type))
            state = next_state
            if packet_type == "DISCONNECT" or state == "CLOSING":
                break
        return result

    def reset(self) -> None:
        self.transitions = {state: dict(row) for state, row in self.original.items()}
        self.reinforcements = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "states": STATES,
            "transitions": {
                state: {f"{key[0]}|{key[1]}": round(value, 5) for key, value in row.items()}
                for state, row in self.transitions.items()
            },
            "reinforcements": self.reinforcements,
        }
