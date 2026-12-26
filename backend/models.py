"""Typed shapes for telemetry, containment rules, saved cases and planner messages."""

from collections.abc import Sequence
from ipaddress import ip_address
from typing import Annotated, Any, Literal, NotRequired, TypedDict, Union

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, field_validator

from settings import settings

Strategy = Literal["block", "rate-limit", "quarantine"]
Scope = Literal["global", "local"]
MAX_CONTAINMENT_HOURS = 72


def parse_ips(raw: Any) -> tuple[list[str], list[str]]:
    """Split a client-supplied value into valid addresses and rejected entries."""
    valid: list[str] = []
    invalid: list[str] = []
    for item in raw if isinstance(raw, list) else [raw]:
        try:
            if not isinstance(item, str):
                raise ValueError
            valid.append(str(ip_address(item.strip())))
        except ValueError:
            invalid.append(str(item)[:60])
    return list(dict.fromkeys(valid)), invalid


def request_id_of(message: Any) -> str | None:
    """The id a widget attached to its action, echoed back so it can match the reply."""
    payload = message.get("payload") if isinstance(message, dict) else None
    request_id = payload.get("requestId") if isinstance(payload, dict) else None
    return request_id[:64] if isinstance(request_id, str) else None


# ── Telemetry ────────────────────────────────────────────────────

class RawEvent(TypedDict):
    """One telemetry event as received, before the detector has seen it."""
    src_ip: str
    dst_ip: str
    port: int
    bytes: int
    protocol: NotRequired[str]
    ts: NotRequired[str | None]
    flags: NotRequired[str | None]
    flow: NotRequired[dict[str, str]]  # sensor-computed features, replayed flows only
    dataset_label: NotRequired[str]


class BlockedEvent(RawEvent):
    blocked: bool


class MitreTechnique(TypedDict):
    id: str
    name: str
    tactic: str


class ClassifiedEvent(TypedDict):
    """An event with the detector's verdict. The UI receives this shape."""
    ts: str
    src_ip: str
    dst_ip: str
    protocol: str
    port: int
    bytes: int
    severity: str
    is_threat: bool
    attack_type: str | None  # set whenever is_threat is true
    score: float
    detector: str
    mitre: MitreTechnique | None


# ── Messages the backend builds ──────────────────────────────────
# What a model or a client sends is validated by the pydantic models below instead.

class WidgetSpec(TypedDict):
    component: str
    id: str
    props: dict[str, Any]


class ChatMessage(TypedDict):
    type: Literal["chat"]
    role: Literal["agent"]
    content: str


class WidgetMessage(WidgetSpec):
    type: Literal["widget"]
    action: Literal["mount"]


class WorkspaceMessage(TypedDict):
    type: Literal["workspace_mount"]
    workspace: dict[str, Any]


PlannerMessage = ChatMessage | WidgetMessage | WorkspaceMessage


# ── Containment ──────────────────────────────────────────────────

class ContainmentRule(BaseModel):
    strategy: Strategy = "block"
    scope: Scope = "global"
    hours: float = 24
    expires: float  # epoch seconds


class ContainmentRequest(BaseModel):
    """An operator's isolate_ip action."""
    ips: list[str]
    strategy: Strategy = "block"
    scope: Scope = "global"
    duration: int = 24
    notes: str = ""

    @field_validator("ips", mode="before")
    @classmethod
    def _only_addresses(cls, value: Any) -> list[str]:
        valid, invalid = parse_ips([] if value is None else value)
        if invalid:
            raise ValueError(f"not valid IP addresses: {', '.join(invalid[:5])}")
        if not valid:
            raise ValueError("no IP address was selected")
        if len(valid) > settings.max_ips_per_action:
            raise ValueError(f"at most {settings.max_ips_per_action} addresses at a time")
        return valid

    @field_validator("duration", mode="before")
    @classmethod
    def _within_limits(cls, value: Any) -> int:
        try:
            return min(MAX_CONTAINMENT_HOURS, max(1, int(value)))
        except (TypeError, ValueError, OverflowError):
            return 24

    @field_validator("notes", mode="before")
    @classmethod
    def _short_text(cls, value: Any) -> str:
        return str(value or "")[:500]

    @classmethod
    def parse(cls, payload: dict) -> "ContainmentRequest":
        """Raises ValueError with a reason that can be shown to the operator."""
        fields = {name: payload[name] for name in cls.model_fields if name in payload}
        try:
            return cls.model_validate({"ips": None, **fields})
        except ValidationError as e:
            error = e.errors()[0]
            if error["loc"][0] == "ips":
                raise ValueError(str(error["ctx"]["error"])) from e
            raise ValueError("unknown strategy or scope") from e


# ── Workspaces and saved cases ───────────────────────────────────

class Widget(BaseModel):
    model_config = ConfigDict(extra="allow")
    component: str
    id: str
    props: dict[str, Any] = {}


class Workspace(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str
    title: str
    threatType: str = ""
    confidence: float = 0.0
    hypothesis: str = ""
    evidence: list[str] = []
    layout: list[Widget] = []


class SavedCase(BaseModel):
    """A case snapshot in Qdrant. Cases saved by older versions may lack fields."""
    case_id: str
    status: str = "active"
    evidence: list[str] = []
    hypothesis: str = ""
    notes: str = ""
    actions_taken: list[str] = []
    timestamp: str = ""
    workspace: Workspace


# ── Planner replies ──────────────────────────────────────────────

class ChatReply(BaseModel):
    type: Literal["chat"]
    role: Literal["agent"] = "agent"
    content: str


class WidgetReply(BaseModel):
    type: Literal["widget"]
    action: Literal["mount"] = "mount"
    component: str
    id: str
    props: dict[str, Any] = {}


class WorkspaceReply(BaseModel):
    type: Literal["workspace_mount"]
    workspace: Workspace


PlannerReply = Annotated[Union[ChatReply, WidgetReply, WorkspaceReply], Field(discriminator="type")]
_planner_reply = TypeAdapter(PlannerReply)


def parse_replies(messages: Sequence[Any]) -> list[ChatReply | WidgetReply | WorkspaceReply]:
    """The valid replies. A malformed one is dropped, and the visitor is told."""
    replies: list[ChatReply | WidgetReply | WorkspaceReply] = []
    malformed = 0
    for message in messages:
        try:
            replies.append(_planner_reply.validate_python(message))
        except ValidationError as e:
            malformed += 1
            print(f"[PLANNER] Dropped a malformed reply: {[error['loc'] for error in e.errors()]}")
    if malformed:
        replies.append(ChatReply(type="chat", content="⚠️ Part of this answer was malformed, so I left it out."))
    return replies
