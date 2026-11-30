"""Multi-round knowledge extraction pipeline.

Offline mode returns the built-in knowledge base.  Online mode runs the four
extraction prompts plus the JSON template prompt several times, performs
majority voting and validates the result before accepting it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from smf.config import SMFConfig
from smf.knowledge.llm import LLMClient, LLMError
from smf.knowledge.prompts import build_prompt
from smf.knowledge.rules import RuleBase
from smf.knowledge.templates import TemplateStore


REQUIRED_TEMPLATE_KEYS = {"packetType", "version", "controlPacketType", "FixedHeader", "VariableHeader", "Payload"}


@dataclass
class ExtractionResult:
    packet_type: str
    version: str
    template: dict[str, Any]
    rules: list[dict[str, Any]]
    source: str
    rounds: int = 0
    agreement: float = 1.0
    variants: int = 1
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "packet_type": self.packet_type,
            "version": self.version,
            "source": self.source,
            "rounds": self.rounds,
            "agreement": round(self.agreement, 3),
            "variants": self.variants,
            "notes": self.notes,
            "template": self.template,
            "rules": self.rules,
        }


class KnowledgeExtractor:
    def __init__(
        self,
        config: SMFConfig | None = None,
        templates: TemplateStore | None = None,
        rules: RuleBase | None = None,
        client: LLMClient | None = None,
    ) -> None:
        self.config = config or SMFConfig()
        self.templates = templates or TemplateStore.load()
        self.rules = rules or RuleBase.load()
        self.client = client or LLMClient(self.config)

    # ------------------------------------------------------------------
    def extract(self, version: str, packet_type: str) -> ExtractionResult:
        packet_type = packet_type.upper()
        builtin = self._builtin(version, packet_type)
        if self.config.offline or not self.client.available:
            builtin.notes.append("offline mode: curated knowledge base used")
            return builtin
        try:
            return self._extract_online(version, packet_type)
        except (LLMError, KeyError, ValueError) as exc:
            builtin.notes.append(f"LLM extraction failed, fallback to builtin: {exc}")
            builtin.source = "builtin_fallback"
            return builtin

    def extract_all(self) -> list[ExtractionResult]:
        results = []
        for key in self.templates.keys():
            version, packet_type = key.split("/", 1)
            if version == "*":
                version = "v5.0"
            results.append(self.extract(version, packet_type))
        return results

    # ------------------------------------------------------------------
    def _builtin(self, version: str, packet_type: str) -> ExtractionResult:
        template = self.templates.get(version, packet_type)
        relevant = []
        for rule in self.rules.rules:
            if rule.packet not in (None, packet_type):
                continue
            if version not in rule.versions:
                continue
            relevant.append(rule.data)
        return ExtractionResult(
            packet_type=packet_type,
            version=version,
            template=template,
            rules=relevant,
            source="builtin",
        )

    def _extract_online(self, version: str, packet_type: str) -> ExtractionResult:
        excerpt = self._spec_excerpt(packet_type)
        rounds = max(1, self.config.llm_rounds)
        notes: list[str] = []
        agreement_scores: list[float] = []

        # 1) four knowledge-extraction prompts
        extracted: dict[str, Any] = {}
        for kind in ("timing", "encoding", "structure", "value"):
            prompt = build_prompt(kind, version, packet_type, excerpt)
            value, agreement, variants = self._majority(prompt, rounds)
            extracted[kind] = value
            agreement_scores.append(agreement)
            if variants > 1:
                notes.append(f"{kind}: {variants} differing rounds, majority used")
            if kind == "structure":
                # feed the structure back into the template prompt
                excerpt = json.dumps(value, ensure_ascii=False)

        # 2) JSON template prompt
        template_prompt = build_prompt("json_template", version, packet_type, excerpt)
        template, agreement, variants = self._majority(template_prompt, rounds)
        agreement_scores.append(agreement)
        if not self._valid_template(template):
            notes.append("LLM template failed validation, builtin template used")
            template = self.templates.get(version, packet_type)

        # 3) convert the value/timing knowledge into rule objects
        rules = self._rules_from_extraction(version, packet_type, extracted)
        source = "llm"
        return ExtractionResult(
            packet_type=packet_type,
            version=version,
            template=template,
            rules=rules,
            source=source,
            rounds=rounds,
            agreement=sum(agreement_scores) / len(agreement_scores),
            variants=max(1, variants),
            notes=notes,
        )

    def _majority(self, prompt: str, rounds: int) -> tuple[dict[str, Any], float, int]:
        canonical: dict[str, tuple[int, dict[str, Any]]] = {}
        last_error: Exception | None = None
        for _ in range(rounds):
            try:
                text = self.client.chat(prompt)
                value = LLMClient.parse_json(text)
            except LLMError as exc:
                last_error = exc
                continue
            key = json.dumps(value, ensure_ascii=False, sort_keys=True)
            count, _ = canonical.get(key, (0, value))
            canonical[key] = (count + 1, value)
        if not canonical:
            raise LLMError(f"all rounds failed: {last_error}")
        key, (count, value) = max(canonical.items(), key=lambda item: item[1][0])
        agreement = count / rounds
        return value, agreement, len(canonical)

    @staticmethod
    def _valid_template(template: dict[str, Any]) -> bool:
        if not REQUIRED_TEMPLATE_KEYS.issubset(template.keys()):
            return False
        return isinstance(template.get("FixedHeader"), dict) and isinstance(template.get("VariableHeader"), dict) and isinstance(template.get("Payload"), dict)

    def _rules_from_extraction(
        self, version: str, packet_type: str, extracted: dict[str, Any]
    ) -> list[dict[str, Any]]:
        rules: list[dict[str, Any]] = []
        value_data = extracted.get("value", {})
        for idx, item in enumerate(value_data.get("fields", []) if isinstance(value_data, dict) else []):
            if not isinstance(item, dict):
                continue
            rule: dict[str, Any] = {
                "id": 9000 + idx,
                "scope": "packet",
                "type": "value_constraint",
                "object": item.get("field", ""),
                "packet": packet_type,
                "versions": [version],
                "rule": item.get("notes", ""),
                "severity": "warning",
                "source": "llm",
            }
            for key in ("min", "max", "enum"):
                if key in item:
                    rule[key] = item[key]
            rules.append(rule)
        timing = extracted.get("timing", {})
        for idx, item in enumerate(timing.get("timing_constraints", []) if isinstance(timing, dict) else []):
            if not isinstance(item, dict):
                continue
            rules.append({
                "id": 9500 + idx,
                "scope": "session",
                "type": "order",
                "object": item.get("after", packet_type),
                "packet": item.get("after", packet_type),
                "versions": [version],
                "rule": item.get("description", ""),
                "expect": {"after": [item.get("before", "CONNECT")]},
                "severity": "warning",
                "source": "llm",
            })
        return rules

    @staticmethod
    def _spec_excerpt(packet_type: str) -> str:
        # A short, deterministic excerpt keeps token usage bounded.  Users can
        # replace it with a real MQTT specification chunk.
        return (
            f"MQTT 规范中与 {packet_type} 控制报文相关的章节："
            "固定报头、可变报头、有效载荷、字段依赖、会话状态与错误处理。"
        )

    # ------------------------------------------------------------------
    def save(self, results: list[ExtractionResult], path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "generated_by": "smf.knowledge.extractor",
            "model": self.config.llm_model,
            "offline": self.config.offline,
            "results": [r.to_dict() for r in results],
        }
        target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return target
