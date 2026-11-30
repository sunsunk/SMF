"""Global configuration objects for SMF.

Every campaign tunable lives here so that a run can be reproduced from a single
dataclass or CLI invocation.
"""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(__file__).resolve().parent / "data"
DEFAULT_RUNTIME_DIR = REPO_ROOT / "runtime"


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ[name])
    except (KeyError, TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ[name])
    except (KeyError, TypeError, ValueError):
        return default


@dataclass
class SMFConfig:
    """Configuration of one fuzzing campaign.

    Defaults are tuned for a balanced exploration/exploitation trade-off.  The
    less obvious values (score normalisation, thresholds) are explained in
    README.md.
    """

    # ------------------------------------------------------------------
    # Target / protocol
    # ------------------------------------------------------------------
    version: str = "v5.0"              # v3.1.1 | v5.0
    host: str = "127.0.0.1"
    port: int = 1883
    broker_pid: int | None = None      # PID used by the resource monitor
    broker_name: str | None = None     # optional auto-discovery by process name
    target_mode: str = "external"      # external | mock

    # ------------------------------------------------------------------
    # Campaign length
    # ------------------------------------------------------------------
    iterations: int = 200
    duration_s: float | None = None    # wall-clock limit, overrides iterations
    random_seed: int | None = 20260521
    wait_ms: int = 500                 # post-execution observation window

    # ------------------------------------------------------------------
    # Seed queue / scheduling
    # ------------------------------------------------------------------
    explore_prob: float = 0.40         # probability of exploring the original queue
    high_threshold: float = 0.25       # score needed for the high-priority queue
    age_threshold: int = 3             # rounds without selection before eviction
    max_high_queue: int = 64
    seeds_per_packet: int = 6          # initial corpus size per packet type
    boundary_prob: float = 0.05        # probability of boundary-value injection
    confirm_high_priority: bool = True  # repeat high-score cases before promotion
    confirm_times: int = 3

    # ------------------------------------------------------------------
    # Mutation
    # ------------------------------------------------------------------
    packet_mutation_prob: float = 0.50  # packet-level vs sequence-level
    p1_boundary: float = 0.40           # P1 constraint boundary injection
    p2_dependency: float = 0.35         # P2 dependency-linked mutation
    p3_properties: float = 0.25         # P3 property mutation
    p4_transition: float = 0.50         # P4 Markov transition adaptation
    p5_violation: float = 0.50          # P5 protocol-state violation
    sequence_length: int = 3            # packets per generated sequence
    mutate_sequence_max: int = 6
    epsilon: float = 0.05               # exploration factor for operator probabilities
    learning_rate: float = 0.10         # how quickly operator probabilities adapt
    operator_window: int = 20           # recent scores used per operator

    # ------------------------------------------------------------------
    # Resource feedback
    # ------------------------------------------------------------------
    weight_mem: float = 0.40
    weight_fd: float = 0.30
    weight_cpu: float = 0.30
    mem_noise_bytes: int = 50 * 1024
    cpu_noise: float = 0.01
    mem_ref_bytes: int = 1024 * 1024   # normalisation reference for memory deltas
    fd_ref: int = 8
    cpu_ref: float = 0.20
    monitor_interval_ms: int = 500

    # ------------------------------------------------------------------
    # Topic generation / dual-end sync
    # ------------------------------------------------------------------
    topic_min_depth: int = 1
    topic_max_depth: int = 6
    topic_p_plus: float = 0.10
    topic_p_sharp: float = 0.05
    topic_publish_delay_ms: int = 60
    sync_channel: str = "smf:topic_channel"
    sync_session: str = "smf_session"
    redis_url: str | None = None       # redis://host:port[/db]; None -> local bus
    sync_interval_ms: int = 0          # 0 -> one topic per iteration

    # ------------------------------------------------------------------
    # LLM knowledge extraction
    # ------------------------------------------------------------------
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o"
    llm_api_key: str | None = None
    llm_temperature: float = 0.2
    llm_rounds: int = 3                # multi-round validation
    llm_timeout: float = 60.0
    offline: bool = True               # default: use the built-in knowledge base

    # ------------------------------------------------------------------
    # Demo / mock broker
    # ------------------------------------------------------------------
    mock_leak_bytes: int = 768 * 1024  # demo-only per-message leak (0 disables)
    mock_log_path: str | None = None

    # ------------------------------------------------------------------
    # Output
    # ------------------------------------------------------------------
    runtime_dir: str = str(DEFAULT_RUNTIME_DIR)
    report_prefix: str = "smf_report"
    verbose: bool = False

    # ------------------------------------------------------------------
    # Derived helpers
    # ------------------------------------------------------------------
    def __post_init__(self) -> None:
        if self.version not in ("v3.1.1", "v5.0"):
            raise ValueError(f"unsupported MQTT version: {self.version}")
        if not 0.0 <= self.explore_prob <= 1.0:
            raise ValueError("explore_prob must be in [0, 1]")
        if not 0.0 < self.high_threshold <= 1.0:
            raise ValueError("high_threshold must be in (0, 1]")
        if self.age_threshold < 1:
            raise ValueError("age_threshold must be >= 1")
        if self.max_high_queue < 1:
            raise ValueError("max_high_queue must be >= 1")
        s1 = self.p1_boundary + self.p2_dependency + self.p3_properties
        if not 0.0 < s1 <= 1.000001:
            raise ValueError("p1+p2+p3 must be in (0, 1]")
        s2 = self.p4_transition + self.p5_violation
        if not 0.0 < s2 <= 1.000001:
            raise ValueError("p4+p5 must be in (0, 1]")
        if self.topic_min_depth < 1 or self.topic_max_depth < self.topic_min_depth:
            raise ValueError("invalid topic depth range")
        if self.seeds_per_packet < 1:
            raise ValueError("seeds_per_packet must be >= 1")

    @property
    def runtime_path(self) -> Path:
        path = Path(self.runtime_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        # never leak credentials into reports
        if data.get("llm_api_key"):
            data["llm_api_key"] = "***"
        return data

    @classmethod
    def from_env(cls, **overrides: Any) -> "SMFConfig":
        """Build a config from environment variables and explicit overrides."""
        cfg = cls(
            version=os.environ.get("SMF_VERSION", "v5.0"),
            host=os.environ.get("SMF_HOST", "127.0.0.1"),
            port=_env_int("SMF_PORT", 1883),
            broker_pid=_env_int("SMF_BROKER_PID", 0) or None,
            broker_name=os.environ.get("SMF_BROKER_NAME") or None,
            explore_prob=_env_float("SMF_EXPLORE_PROB", 0.40),
            high_threshold=_env_float("SMF_HIGH_THRESHOLD", 0.25),
            redis_url=os.environ.get("SMF_REDIS_URL") or None,
            llm_api_key=os.environ.get("SMF_LLM_API_KEY")
            or os.environ.get("OPENAI_API_KEY"),
            llm_base_url=os.environ.get("SMF_LLM_BASE_URL", "https://api.openai.com/v1"),
            llm_model=os.environ.get("SMF_LLM_MODEL", "gpt-4o"),
            offline=os.environ.get("SMF_ONLINE", "0") not in ("1", "true", "True"),
            mock_leak_bytes=_env_int("SMF_MOCK_LEAK_BYTES", 768 * 1024),
        )
        for key, value in overrides.items():
            if value is not None and hasattr(cfg, key):
                setattr(cfg, key, value)
        cfg.__post_init__()
        return cfg
