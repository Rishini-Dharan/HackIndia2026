"""Keeps planner calls inside the provider's shared rate limits."""

import re
import time
from collections import deque
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import TypedDict

from settings import settings

# Shared LLM budget across all visitors. The real gate is the provider's reported
# token budget (see tokens_available); this per-minute call count is a backstop
# against a flood of calls before the first response headers arrive.
GLOBAL_LLM_CALLS_PER_MINUTE = settings.global_llm_calls_per_minute
_llm_call_times: deque[float] = deque()


# Token budget reported by the provider. Groq sends x-ratelimit-remaining-tokens and
# x-ratelimit-reset-tokens on every response (and retry-after on a 429). Call sizes
# vary with how much memory context a visitor has, so counting calls alone can't
# prevent 429s; checking the reported token budget can.
# The default covers a full answer to a typical prompt. The longest prompts measured (about
# 1,600 tokens) with a maximum-length answer could still overrun; Groq then answers 429 and
# the next option takes over. A higher threshold would use the scripted planner more often.
MIN_TOKENS_FOR_CALL = (settings.llm_max_output_tokens + settings.llm_prompt_tokens_estimate
                       if settings.min_tokens_for_call is None else settings.min_tokens_for_call)


class TokenBudget(TypedDict):
    remaining: int | None  # None until the provider has reported it
    limit: int | None  # tokens in a full window
    reset_at: float
    in_flight: int  # calls started but not finished, which `remaining` doesn't include


# Groq meters tokens per model, so each model in the fallback chain has its own budget.
_token_budgets: dict[str, TokenBudget] = {}


def budget_for(model: str) -> TokenBudget:
    return _token_budgets.setdefault(model, {"remaining": None, "limit": None, "reset_at": 0.0, "in_flight": 0})


@contextmanager
def reserved_tokens(model: str) -> Iterator[None]:
    """Hold room for one call while it runs. Enter it right after tokens_available(), with no
    await in between, or simultaneous messages all see the same room."""
    budget = budget_for(model)
    budget["in_flight"] += 1
    try:
        yield
    finally:
        budget["in_flight"] -= 1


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
    if (limit := headers.get("x-ratelimit-limit-tokens")) and limit.isdigit():
        budget["limit"] = int(limit)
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
    room = budget["remaining"]
    if room is None or now >= budget["reset_at"]:
        room = budget["limit"]  # a new window
        if room is None or not budget["in_flight"]:
            return True  # let the call find out
    return room >= MIN_TOKENS_FOR_CALL * (budget["in_flight"] + 1)


def llm_calls_available(now: float | None = None) -> bool:
    now = time.time() if now is None else now
    while _llm_call_times and now - _llm_call_times[0] > 60:
        _llm_call_times.popleft()
    if len(_llm_call_times) >= GLOBAL_LLM_CALLS_PER_MINUTE:
        return False
    _llm_call_times.append(now)
    return True
