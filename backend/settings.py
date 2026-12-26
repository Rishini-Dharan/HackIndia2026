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
    "langfuse_public_key": "LANGFUSE_PUBLIC_KEY",
    "langfuse_secret_key": "LANGFUSE_SECRET_KEY",
    "langfuse_host": "LANGFUSE_HOST",
}


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True)

    # Visitor limits
    chats_per_minute: int = Field(default=10, ge=1)
    chats_per_minute_per_ip: int = Field(default=40, ge=1)
    actions_per_minute: int = Field(default=60, ge=1)
    max_sessions: int = Field(default=2000, ge=10)
    idle_session_seconds: int = Field(default=3600, ge=60)
    max_chat_chars: int = Field(default=2000, ge=1)

    # Alerting
    alert_min_detections: int = Field(default=3, ge=1)
    alert_window_seconds: int = Field(default=60, ge=1)
    dismiss_seconds: int = Field(default=600, ge=0)  # a dismissed source stays quiet this long
    pending_case_seconds: int = Field(default=600, ge=0)  # a queued attacker older than this opens no case
    max_pending_cases: int = Field(default=20, ge=0)
    topology_window_seconds: int = Field(default=600, ge=1)

    # Containment
    rate_limit_pass: float = Field(default=0.10, ge=0, le=1)  # share of traffic a rate-limited source keeps
    max_ips_per_action: int = Field(default=50, ge=1)

    # Memory
    max_queued_history: int = Field(default=200, ge=1)  # chat history writes beyond this are dropped

    # Planner calls. Reasoning models spend part of the output cap on reasoning.
    llm_max_output_tokens: int = Field(default=2048, ge=64)
    llm_timeout_seconds: float = Field(default=30, gt=0)

    # Optional tracing (see llm_trace.py)
    langfuse_public_key: str = ""
    langfuse_secret_key: SecretStr = SecretStr("")
    langfuse_host: str = "https://cloud.langfuse.com"

    @classmethod
    def from_env(cls) -> "Settings":
        names = {field: ENV_NAMES.get(field, f"QG_{field.upper()}") for field in cls.model_fields}
        return cls(**{field: os.environ[name] for field, name in names.items() if os.getenv(name)})


settings = Settings.from_env()
