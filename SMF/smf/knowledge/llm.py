"""Optional OpenAI-compatible LLM client (no third-party dependency)."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any

from smf.config import SMFConfig


class LLMError(RuntimeError):
    pass


class LLMClient:
    """Minimal chat-completions client.

    Configure with ``SMF_LLM_API_KEY`` / ``SMF_LLM_BASE_URL`` /
    ``SMF_LLM_MODEL``.  Any OpenAI-compatible endpoint (OpenAI, DeepSeek,
    Qwen, a local vLLM server, ...) works.
    """

    def __init__(self, config: SMFConfig | None = None) -> None:
        self.config = config or SMFConfig()
        self.api_key = self.config.llm_api_key
        self.base_url = self.config.llm_base_url.rstrip("/")
        self.model = self.config.llm_model
        self.timeout = self.config.llm_timeout

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    def chat(self, prompt: str, *, temperature: float | None = None, json_mode: bool = True) -> str:
        if not self.api_key:
            raise LLMError("no API key configured (set SMF_LLM_API_KEY)")
        url = self.base_url
        if not url.endswith("/chat/completions"):
            url += "/chat/completions"
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "You output only valid JSON when asked."},
                {"role": "user", "content": prompt},
            ],
            "temperature": self.config.llm_temperature if temperature is None else temperature,
        }
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
                "User-Agent": "SMF/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise LLMError(f"HTTP {exc.code}: {detail[:500]}") from exc
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise LLMError(f"LLM request failed: {exc}") from exc
        try:
            return payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"unexpected LLM response: {payload}") from exc

    @classmethod
    def parse_json(cls, text: str) -> dict[str, Any]:
        text = text.strip()
        if text.startswith("```"):
            text = re.sub(r"^```(?:json)?\s*", "", text)
            text = re.sub(r"\s*```$", "", text)
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise LLMError("response does not contain a JSON object")
        candidate = text[start:end + 1]
        try:
            value = json.loads(candidate)
        except json.JSONDecodeError as exc:
            raise LLMError(f"invalid JSON from LLM: {exc}") from exc
        if not isinstance(value, dict):
            raise LLMError("LLM JSON root must be an object")
        return value
