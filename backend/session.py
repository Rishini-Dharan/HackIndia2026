"""
Per-visitor state for the public demo.

Each browser gets a client id (kept in localStorage) and its own Session: its own
workspace, simulated attack, blocklist, detector window and saved cases. Code
reads the active session through current_session(), which is set per WebSocket message, per
simulator tick and per ingest batch via the `use_session` context manager.
Outside any context current_session() returns a default session (used by tests, the CLI eval,
and ingest batches when nobody is connected).
"""

import re
import time
import uuid
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ml_detector import MLAnomalyDetector
from models import ClassifiedEvent, ContainmentRule
from settings import settings

DEFAULT_CLIENT_ID = "_default"
CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")
IDLE_SESSION_TTL_SECONDS = settings.idle_session_seconds


@dataclass
class Session:
    client_id: str
    # investigation workspace (ws_handler)
    current_workspace: dict = field(default_factory=dict)
    last_evidence: list = field(default_factory=list)
    attacker_ip: str = ""
    victim_ip: str = ""
    case_id: str = ""
    # simulation and containment (anomaly_simulator)
    is_attack_active: bool = False
    blocked_ips: set = field(default_factory=set)
    recent_events: deque[tuple[float, ClassifiedEvent]] = field(default_factory=lambda: deque(maxlen=1000))
    # Kept apart from recent_events, where ordinary traffic would push them out within minutes.
    recent_detections: deque[tuple[float, ClassifiedEvent]] = field(
        default_factory=lambda: deque(maxlen=settings.max_recent_detections))
    detector: MLAnomalyDetector = field(default_factory=MLAnomalyDetector)
    last_seen: float = field(default_factory=time.time)
    chat_times: deque = field(default_factory=deque)
    detections_by_src: dict = field(default_factory=dict)
    attack_family: str | None = None  # UNSW-NB15 family replayed by the current simulated attack
    sim_attacker: str = "45.33.12.99"  # source address of the current simulated attack
    containment: dict[str, ContainmentRule] = field(default_factory=dict)  # blocked_ips holds the same keys
    expired_rules: list[str] = field(default_factory=list)  # expired, visitor not told yet
    # investigation bookkeeping
    last_case_id: str = ""
    last_save_time: datetime = datetime.min.replace(tzinfo=timezone.utc)
    hypothesis: str = ""  # as first detected, kept for reports
    case_status: str = ""  # "", active, neutralized or false_positive
    actions_taken: list = field(default_factory=list)
    pending_cases: dict[str, tuple[float, ClassifiedEvent]] = field(default_factory=dict)  # src ip -> (time, event), seen while another case is open
    dismissed: dict = field(default_factory=dict)  # src ip -> time the operator dismissed it
    false_positives: set = field(default_factory=set)  # dismissed sources the operator judged legitimate
    acknowledged: set = field(default_factory=set)  # incident ids
    pending_saves: set = field(default_factory=set)  # memory writes still running
    events_seen: int = 0
    detections_seen: int = 0
    # Real telemetry skipped because this visitor's browser was still busy with an earlier batch.
    missed_events: int = 0
    last_missed_notice: float = 0.0
    # connection and limits
    connections: int = 0
    client_ip: str | None = None
    action_times: deque = field(default_factory=deque)
    message_times: deque = field(default_factory=deque)
    agent_mode: dict | None = None  # what answered this visitor's last message


SESSIONS: dict[str, Session] = {}
_current: ContextVar[Session | None] = ContextVar("qg_session", default=None)


def normalize_client_id(raw: str | None) -> str:
    """Accept a well-formed client id from the browser, otherwise mint one."""
    return raw if raw and CLIENT_ID_RE.match(raw) else uuid.uuid4().hex


def get_or_create(client_id: str) -> Session:
    session = SESSIONS.get(client_id)
    if session is None:
        _enforce_session_cap()
        session = SESSIONS[client_id] = Session(client_id=client_id)
        with use_session(session):
            import workspace
            workspace.reset_current_workspace()
    session.last_seen = time.time()
    return session


def current_session() -> Session:
    """The active session, or the default one outside any session context."""
    return _current.get() or get_or_create(DEFAULT_CLIENT_ID)


def current_client_id() -> str:
    return current_session().client_id


@contextmanager
def use_session(session: Session) -> Iterator[Session]:
    token = _current.set(session)
    try:
        yield session
    finally:
        _current.reset(token)


CHATS_PER_MINUTE = settings.chats_per_minute
ACTIONS_PER_MINUTE = settings.actions_per_minute
# A client id is chosen by the browser, so the per-visitor limit alone can be reset
# by picking a new one. This second limit follows the network address.
CHATS_PER_MINUTE_PER_IP = settings.chats_per_minute_per_ip
MAX_SESSIONS = settings.max_sessions
_ip_chat_times: dict[str, deque] = {}


def _has_room(times: deque, limit: int, now: float) -> bool:
    while times and now - times[0] > 60:
        times.popleft()
    return len(times) < limit


def allow_chat(session: "Session", now: float | None = None) -> bool:
    """Limit chat messages per visitor and, when the address is known, per address."""
    now = time.time() if now is None else now
    if not _has_room(session.chat_times, CHATS_PER_MINUTE, now):
        return False
    if session.client_ip:
        if len(_ip_chat_times) > 5000:
            for ip in [ip for ip, t in _ip_chat_times.items() if not t or now - t[-1] > 60]:
                del _ip_chat_times[ip]
        by_ip = _ip_chat_times.setdefault(session.client_ip, deque())
        if not _has_room(by_ip, CHATS_PER_MINUTE_PER_IP, now):
            return False
        by_ip.append(now)
    session.chat_times.append(now)
    return True


def allow_action(session: "Session", now: float | None = None) -> bool:
    now = time.time() if now is None else now
    if not _has_room(session.action_times, ACTIONS_PER_MINUTE, now):
        return False
    session.action_times.append(now)
    return True


def allow_message(session: "Session", now: float | None = None) -> bool:
    """Limit messages of every kind, including malformed ones and those the other limits
    refused, since each still gets an answer."""
    now = time.time() if now is None else now
    if not _has_room(session.message_times, settings.messages_per_minute, now):
        return False
    session.message_times.append(now)
    return True


def _enforce_session_cap() -> None:
    """Drop the longest-idle disconnected sessions once MAX_SESSIONS is reached."""
    if len(SESSIONS) < MAX_SESSIONS:
        return
    idle = sorted((s for c, s in SESSIONS.items() if c != DEFAULT_CLIENT_ID and s.connections == 0),
                  key=lambda s: s.last_seen)
    for s in idle[:max(1, MAX_SESSIONS // 10)]:
        del SESSIONS[s.client_id]


def evict_idle(connected_client_ids: set[str]) -> None:
    """Drop sessions nobody has used for an hour (saved cases stay in Qdrant)."""
    cutoff = time.time() - IDLE_SESSION_TTL_SECONDS
    for cid in [c for c, s in SESSIONS.items()
                if c != DEFAULT_CLIENT_ID and c not in connected_client_ids and s.last_seen < cutoff]:
        del SESSIONS[cid]
