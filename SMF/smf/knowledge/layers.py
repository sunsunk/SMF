"""Protocol layered representation.

The knowledge base is grouped into a *base layer* (global data representation
rules), a *structure layer* (per-packet field layouts) and a *behavior layer*
(state machine, ordering and cross-field constraints).  The concrete structure
and behavior are represented by the templates and rules; this module provides
the explicit, inspectable aggregate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from smf.knowledge.rules import RuleBase
from smf.knowledge.templates import TemplateStore


BASE_LAYER: dict[str, Any] = {
    "protocols": {
        "v3.1.1": {"level": 4, "control_packets": 14, "properties": False},
        "v5.0": {"level": 5, "control_packets": 15, "properties": True},
    },
    "transport": "TCP (WebSocket is out of scope for this engine)",
    "encodings": {
        "Bit": "4-bit flags / 1-bit fields",
        "Byte": "unsigned 8-bit",
        "TwoByteInteger": "big-endian uint16",
        "FourByteInteger": "big-endian uint32",
        "VariableByteInteger": "7 data bits per byte, high bit = continuation, 1..4 bytes, max 268435455",
        "UTF-8String": "uint16 length prefix + UTF-8 bytes",
        "BinaryData": "uint16 length prefix + bytes",
        "UTF-8StringPair": "two length-prefixed UTF-8 strings",
    },
    "topic_rules": {
        "separator": "/",
        "single_level_wildcard": "+",
        "multi_level_wildcard": "# (last level only)",
        "publish_topic_forbids_wildcards": True,
        "levels_are_case_sensitive": True,
    },
}


@dataclass
class KnowledgeLayers:
    version: str
    base: dict[str, Any]
    structure: dict[str, Any]
    behavior: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "base": self.base,
            "structure": self.structure,
            "behavior": self.behavior,
        }

    def summary(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "structure_templates": self.structure.get("template_count", 0),
            "packet_types": len(self.structure.get("packets", {})),
            "rules": self.behavior.get("rule_count", 0),
            "packet_rules": self.behavior.get("packet_rule_count", 0),
            "session_rules": self.behavior.get("session_rule_count", 0),
            "states": self.behavior.get("states", []),
        }


def build_layers(
    version: str,
    templates: TemplateStore | None = None,
    rules: RuleBase | None = None,
) -> KnowledgeLayers:
    templates = templates or TemplateStore.load()
    rules = rules or RuleBase.load()
    packets: dict[str, Any] = {}
    for key in templates.keys():
        template_version, packet_type = key.split("/", 1)
        if template_version not in (version, "*"):
            continue
        template = templates.templates[key]
        packets[packet_type] = {
            "control_packet_type": template.get("controlPacketType"),
            "fixed_header_fields": list(template.get("FixedHeader", {}).keys()),
            "variable_header_fields": list(template.get("VariableHeader", {}).keys()),
            "payload_fields": list(template.get("Payload", {}).keys()),
            "description": template.get("description", ""),
        }
    structure = {
        "template_count": len(packets),
        "packets": packets,
    }
    relevant_rules = [r for r in rules.rules if version in r.versions]
    behavior = {
        "rule_count": len(relevant_rules),
        "packet_rule_count": sum(1 for r in relevant_rules if r.scope == "packet"),
        "session_rule_count": sum(1 for r in relevant_rules if r.scope == "session"),
        "states": [
            "DISCONNECTED", "CONNECTED", "SUBSCRIBED", "PUBLISHING",
            "QOS1_WAIT", "QOS2_WAIT_REC", "QOS2_WAIT_COMP", "CLOSING",
        ],
        "ordering": [
            r.data for r in relevant_rules if r.type == "order"
        ],
        "resource_rules": [
            r.data for r in relevant_rules if r.type == "resource"
        ],
    }
    return KnowledgeLayers(version=version, base=BASE_LAYER, structure=structure, behavior=behavior)


@dataclass
class KnowledgeBase:
    templates: TemplateStore = field(default_factory=TemplateStore.load)
    rules: RuleBase = field(default_factory=RuleBase.load)

    def layers(self, version: str = "v5.0") -> KnowledgeLayers:
        return build_layers(version, self.templates, self.rules)

    def summary(self) -> dict[str, Any]:
        return {
            "templates": self.templates.count(),
            "rules": self.rules.count(),
            "v5": self.layers("v5.0").summary(),
            "v3": self.layers("v3.1.1").summary(),
        }
