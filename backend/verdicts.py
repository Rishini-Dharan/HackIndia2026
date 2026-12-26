"""
Decides whether a chat message closes the open case as a false positive.

Only short, exact statements and orders close it. Anything else that seems to claim a false
positive gets a button, because free text can't be judged safely ("that was a false
positive yesterday, now it is real"). frontend/src/store/verdict.ts has the same rules for
the browser sandbox; tests/verdict_phrases.json is checked against both in CI.
"""

import re
from typing import Literal

_LEAD_IN = r"^\s*(?:(?:please|ok|okay|yes|yeah|no|confirmed|actually|hey)\b[\s,.:!]*)*"
_POLITE = r"(?:(?:can|could|would|will) you\s+(?:please\s+)?)?"
_NOUN = r"(?:case|alert|detection|activity|traffic|incident|threat|event|one|source|login|session)"
_NAMED = r"INV-\d[\d-]*|\d{1,3}(?:\.\d{1,3}){3}"
_SUBJECT = rf"(?:(?:this|that|it|the|these|those)(?:\s+{_NOUN})?|(?:case\s+)?(?:{_NAMED}))"
_IS = r"(?:['’]s|\s+is|\s+was|\s+were|\s+are)"
_VERDICT = r"(?:\s+(?:a|an|just|clearly|definitely|actually|only))*\s+(?:false[ -](?:positive|alarm)s?|legitimate|legit)"
# What the activity was may follow ("... backup admin session"). Any other words need the button.
_ACTIVITY = r"(?:\s+(?:backup|admin|administrator|maintenance|scheduled|scan|test|session|activity|traffic|login|alert|job))*"

_EXACT = re.compile(
    rf"{_LEAD_IN}(?:"
    rf"{_SUBJECT}{_IS}{_VERDICT}{_ACTIVITY}[\s.!]*"
    rf"|{_POLITE}(?:mark|close|dismiss|resolve|classify|treat|flag)(?:\s+{_SUBJECT})?(?:\s+as)?{_VERDICT}{_ACTIVITY}[\s.!?]*"
    rf"|(?:a\s+)?false[ -](?:positive|alarm)[\s.!]*"
    rf")$", re.I)
_CLAIM = re.compile(r"\bfalse[ -](?:positive|alarm)\b(?!\s+(?:rate|ratio))"
                    r"|(?:\b(?:is|was|looks?|seems?)|['’]s)\s+(?:\w+\s+)?legit(?:imate)?\b", re.I)
_NOT_A_CLAIM = re.compile(
    rf"\?\s*$|\b(?:not|isn['’]?t|wasn['’]?t|never|don['’]?t|doubt)\b"
    rf"|{_LEAD_IN}(?:is|was|are|were|do|does|did|what|how|why|when|which|who|where|if|whether|should|could|would|can"
    rf"|explain|show|list|define|describe|tell|give|count|check)\b", re.I)


def classify_verdict(text: str, case_id: str = "", source: str = "") -> Literal["close", "ask"] | None:
    """"close" for an exact verdict on the open case, "ask" for an unclear one, None when
    the message makes no such claim."""
    if _EXACT.match(text):
        named = re.search(_NAMED, text, re.I)
        about_this_case = named is None or named.group(0).upper() in (case_id.upper(), source)
        return "close" if about_this_case else "ask"
    return "ask" if _CLAIM.search(text) and not _NOT_A_CLAIM.search(text) else None
