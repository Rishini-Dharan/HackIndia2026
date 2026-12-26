"""Keeps planner calls inside the provider's shared rate limits."""

import re
import time
from collections import deque
from collections.abc import Mapping

from settings import settings

# Shared LLM budget across all visitors. The real gate is the provider's reported
# token budget (see tokens_available); this per-minute call count is a backstop
# against a flood of calls before the first response headers arrive.
GLOBAL_LLM_CALLS_PER_MINUTE = settings.global_llm_calls_per_minute
_llm_call_times: deque = deque()


# Token budget reported by the provider. Groq sends x-ratelimit-remaining-tokens and
# x-ratelimit-reset-tokens on every response (and retry-after on a 429). Call sizes
# vary with how much memory context a visitor has, so counting calls alone can't
# prevent 429s; checking the reported token budget can.
# Default: a full answer plus a short prompt. Groq has counted up to about 1,600 prompt
# tokens, so a maximum-length answer can still overrun. A higher threshold would hand more
# visitors to the scripted planner, and the largest answer measured was under 1,000 tokens.
PROMPT_TOKENS_ESTIMATE = 1000
MIN_TOKENS_FOR_CALL = (settings.llm_max_output_tokens + PROMPT_TOKENS_ESTIMATE
                       if settings.min_tokens_for_call is None else settings.min_tokens_for_call)
# Groq meters tokens per model, so each model in the fallback chain has its own budget.
_token_budgets: dict[str, dict] = {}


def budget_for(model: str) -> dict:
    return _token_budgets.setdefault(model, {"remaining": None, "reset_at": 0.0})


def _parse_duration(value: str) -> float | None:
    """Groq durations look like '7.66s', '2m59.56s', '1h2m3s' or '850ms'."""
    if not value:
        return None
    value = value.strip()
    try:
        return float(value)  # retry-after is plain seconds
    except ValueError:
        pass
    parts = re.findall(r"(\d+(?:\.\d+)?)(ms|h|m|s)", value)
    if not parts:
        return None
    scale = {"h": 3600, "m": 60, "s": 1, "ms": 0.001}
    return sum(float(n) * scale[u] for n, u in parts)


def record_rate_limit_headers(headers: Mapping[str, str], model: str, now: float | None = None) -> None:
    now = time.time() if now is None else now
    budget = budget_for(model)
    remaining = headers.get("x-ratelimit-remaining-tokens")
    reset = _parse_duration(headers.get("retry-after") or headers.get("x-ratelimit-reset-tokens") or "")
    if remaining is not None:
        try:
            budget["remaining"] = int(float(remaining))
        except ValueError:
            return
    if headers.get("retry-after"):
        budget["remaining"] = 0  # a 429: nothing left until the reset
    if reset is not None:
        budget["reset_at"] = now + reset


def tokens_available(model: str, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    budget = budget_for(model)
    if budget["remaining"] is None or now >= budget["reset_at"]:
        return True  # unknown or window already reset: let the call find out
    return budget["remaining"] >= MIN_TOKENS_FOR_CALL


def llm_calls_available(now: float | None = None) -> bool:
    now = time.time() if now is None else now
    while _llm_call_times and now - _llm_call_times[0] > 60:
        _llm_call_times.popleft()
    if len(_llm_call_times) >= GLOBAL_LLM_CALLS_PER_MINUTE:
        return False
    _llm_call_times.append(now)
    return True
