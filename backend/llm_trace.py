"""
Token and latency record for every planner call.

Always logs one line. With LANGFUSE_PUBLIC_KEY and LANGFUSE_SECRET_KEY set, the same
numbers also go to Langfuse's OpenTelemetry endpoint. Prompts and answers are never sent
or logged, because visitors type them.
"""

import hashlib
import json
import secrets

import httpx

import qdrant_memory
from session import current_client_id
from settings import settings


def _otlp_span(provider: str, model: str, started: float, ended: float, usage: dict, error: str) -> dict:
    # Hashed: the client id itself is what gives a browser access to its session.
    session_hash = hashlib.sha256(current_client_id().encode()).hexdigest()[:16]
    attributes = {
        "langfuse.observation.type": "generation",
        "langfuse.observation.model.name": model,
        "langfuse.observation.usage_details": json.dumps(usage),
        "langfuse.observation.level": "ERROR" if error else "DEFAULT",
        "langfuse.observation.status_message": error,
        "langfuse.session.id": session_hash,
        "gen_ai.system": provider,
    }
    span = {
        "traceId": secrets.token_hex(16), "spanId": secrets.token_hex(8), "name": "plan_investigation", "kind": 3,
        "startTimeUnixNano": str(int(started * 1e9)), "endTimeUnixNano": str(int(ended * 1e9)),
        "attributes": [{"key": key, "value": {"stringValue": value}} for key, value in attributes.items() if value],
        "status": {"code": 2 if error else 1},
    }
    service = {"key": "service.name", "value": {"stringValue": "qguardian-backend"}}
    return {"resourceSpans": [{"resource": {"attributes": [service]},
                               "scopeSpans": [{"scope": {"name": "qguardian.planner"}, "spans": [span]}]}]}


def _send(body: dict) -> None:
    try:
        httpx.post(f"{settings.langfuse_host.rstrip('/')}/api/public/otel/v1/traces", json=body, timeout=settings.langfuse_timeout_seconds,
                   auth=(settings.langfuse_public_key, settings.langfuse_secret_key.get_secret_value()),
                   headers={"x-langfuse-ingestion-version": "4"}).raise_for_status()
    except httpx.HTTPError as e:
        print(f"[TRACE] Langfuse export failed: {type(e).__name__}")


def record_call(provider: str, model: str, started: float, ended: float, usage: dict | None = None, error: str = "") -> None:
    """`usage` is the provider's OpenAI-style usage block; `error` must not contain message text."""
    usage = usage or {}
    tokens = {"input": int(usage.get("prompt_tokens") or 0), "output": int(usage.get("completion_tokens") or 0)}
    print(f"[LLM] {provider} {model} {(ended - started) * 1000:.0f}ms in={tokens['input']} out={tokens['output']} {error or 'ok'}")
    if settings.langfuse_public_key and settings.langfuse_secret_key.get_secret_value():
        qdrant_memory.submit_low_priority(_send, _otlp_span(provider, model, started, ended, tokens, error))
