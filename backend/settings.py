"""
Tunable limits and timings, read once from the environment at startup.

Each field is set by QG_<FIELD NAME>, except the ones listed in ENV_NAMES. An invalid
value stops the server with a clear message instead of failing later.
"""

import os

from pydantic import BaseModel, ConfigDict, Field, SecretStr

ENV_NAMES = {
    "llm_max_output_tokens": "LLM_MAX_OUTPUT_TOKENS",
    "llm_timeout_seconds": "LLM_TIMEOUT_SECONDS",
    "min_tokens_for_call": "MIN_TOKENS_FOR_CALL",
    "global_llm_calls_per_minute": "GLOBAL_LLM_CALLS_PER_MINUTE",
    "langfuse_public_key": "LANGFUSE_PUBLIC_KEY",
    "langfuse_secret_key": "LANGFUSE_SECRET_KEY",
    "langfuse_host": "LANGFUSE_HOST",
}

# Earlier names, still read when the new one is not set.
OLD_ENV_NAMES = {"low_priority_workers": "QG_HISTORY_WORKERS", "max_queued_low_priority": "QG_MAX_QUEUED_HISTORY"}


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True)

    # Visitor limits
    chats_per_minute: int = Field(default=10, ge=1)
    chats_per_minute_per_ip: int = Field(default=40, ge=1)
    actions_per_minute: int = Field(default=60, ge=1)
    messages_per_minute: int = Field(default=300, ge=1)  # of any kind; beyond it the connection is closed
    max_sessions: int = Field(default=2000, ge=10)
    # Each connected visitor costs simulator time twice a second, so connections are capped too.
    max_connections: int = Field(default=150, ge=1)
    max_connections_per_ip: int = Field(default=30, ge=1)
    # Below ingest_takeover_seconds, or the simulator would resume between batches.
    ingest_wait_seconds: float = Field(default=1, gt=0)  # for browsers to receive a batch before /ingest answers
    missed_notice_seconds: float = Field(default=60, ge=0)  # tell a slow visitor about skipped events at most this often
    send_timeout_seconds: float = Field(default=5, gt=0)  # a browser that stops reading is disconnected
    max_panel_rows: int = Field(default=15, ge=1)  # top talkers and latest detections
    max_ingest_bytes: int = Field(default=1_000_000, ge=1000)
    idle_session_seconds: int = Field(default=3600, ge=60)
    max_chat_chars: int = Field(default=2000, ge=1)

    # Alerting
    alert_min_detections: int = Field(default=3, ge=1)
    alert_window_seconds: int = Field(default=60, ge=1)
    dismiss_seconds: int = Field(default=600, ge=0)  # a dismissed source stays quiet this long
    pending_case_seconds: int = Field(default=600, ge=0)  # a queued attacker older than this opens no case
    max_pending_cases: int = Field(default=20, ge=0)
    topology_window_seconds: int = Field(default=600, ge=1)
    max_recent_detections: int = Field(default=5000, ge=100)  # per visitor, inside that window
    ssh_brute_attempts: int = Field(default=10, ge=2)  # connections from one source to one host
    ssh_brute_window_seconds: float = Field(default=60, gt=0)
    ingest_takeover_seconds: float = Field(default=3, gt=0)  # the simulator pauses this long after an ingest batch

    # Containment
    rate_limit_pass: float = Field(default=0.10, ge=0, le=1)  # share of traffic a rate-limited source keeps
    max_ips_per_action: int = Field(default=50, ge=1)

    # Memory
    qdrant_timeout_seconds: int = Field(default=5, ge=1)
    qdrant_retry_seconds: float = Field(default=60, gt=0)  # between attempts to reach an unreachable cloud store
    embedding_timeout_seconds: float = Field(default=8, gt=0)
    # A different embedding model must return vectors of the size set in qdrant_memory.py.
    gemini_embedding_model: str = "gemini-embedding-2"
    gemini_api_url: str = "https://generativelanguage.googleapis.com/v1beta"
    openai_embedding_model: str = "text-embedding-3-small"
    memory_workers: int = Field(default=16, ge=1)
    low_priority_workers: int = Field(default=4, ge=1)
    max_queued_low_priority: int = Field(default=200, ge=1)  # traces beyond this are dropped
    openai_api_url: str = "https://api.openai.com/v1"  # embeddings and planner

    # Planner calls. Reasoning models spend part of the output cap on reasoning.
    llm_max_output_tokens: int = Field(default=2048, ge=64)
    llm_timeout_seconds: float = Field(default=30, gt=0)
    min_tokens_for_call: int | None = Field(default=None, ge=0)  # None: output cap plus the prompt estimate
    llm_prompt_tokens_estimate: int = Field(default=1000, ge=0)
    global_llm_calls_per_minute: int = Field(default=30, ge=0)

    # Optional tracing (see llm_trace.py)
    langfuse_public_key: str = ""
    langfuse_secret_key: SecretStr = SecretStr("")
    langfuse_host: str = "https://cloud.langfuse.com"
    langfuse_timeout_seconds: float = Field(default=5, gt=0)

    @classmethod
    def from_env(cls) -> "Settings":
        found = {}
        for field in cls.model_fields:
            name = ENV_NAMES.get(field, f"QG_{field.upper()}")
            if value := os.getenv(name) or os.getenv(OLD_ENV_NAMES.get(field, name)):
                found[field] = value
        return cls.model_validate(found)


settings = Settings.from_env()
