"""SMF - Smart MQTT Fuzzer.

SMF is a protocol-aware MQTT broker fuzzer built around a structured protocol
knowledge base, adaptive seed generation, dual-end publish/subscribe testing,
and resource-feedback-driven mutation.

The package uses only the Python standard library. Optional integrations
(OpenAI-compatible LLM endpoint, Redis, psutil) are detected at runtime.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
