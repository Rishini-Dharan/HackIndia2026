"""
Q-Guardian OS — FastAPI WebSocket Backend
Entry point: WebSocket chat, /ingest for the Java ingester, and /health.
"""

import asyncio
import json
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv

# Load .env from parent directory (qguardian-os/.env)
_env_path = Path(__file__).resolve().parent.parent / ".env"
if _env_path.exists() and not os.getenv("QG_SKIP_DOTENV"):  # tests set this so they never use real keys
    load_dotenv(_env_path)
    print(f"[CONFIG] Loaded env from {_env_path}")

import hmac
from ipaddress import IPv4Address, ip_address, ip_network
from datetime import datetime, timezone
import time
from typing import Any, cast

from fastapi import FastAPI, HTTPException, Security, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, Field, ValidationError, field_validator
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from connections import agent_message
from log_privacy import error_name, hide_query_strings
from models import RawEvent, request_id_of
from settings import settings
from ws_handler import ConnectionManager, handle_ws_message, session_state
import anomaly_simulator as sim
import session
import qdrant_memory
import llm_orchestrator


manager = ConnectionManager()
hide_query_strings()  # uvicorn has set up its loggers by the time it imports this module

# Shared secrets. Unset means open access, which is fine on localhost; any public
# deployment must set QG_INGEST_TOKEN (render.yaml generates one).
INGEST_TOKEN = os.getenv("QG_INGEST_TOKEN", "")
WS_TOKEN = os.getenv("QG_WS_TOKEN", "")
# Header the hosting proxy sets to the visitor's address (Render: cf-connecting-ip).
CLIENT_IP_HEADER = os.getenv("QG_CLIENT_IP_HEADER", "")


def _network_of(address: str | None) -> str | None:
    """What counts as one address for the limits. An IPv6 user has a whole /64 to pick from."""
    try:
        ip = ip_address((address or "").strip())
    except ValueError:
        return address
    if isinstance(ip, IPv4Address):
        return str(ip)
    return str(ip.ipv4_mapped or ip_network((ip, 64), strict=False))


def _client_ip(websocket: WebSocket) -> str | None:
    """The visitor's address for rate limiting, or None when only a proxy's is known
    (limiting on that would throttle every visitor together)."""
    if CLIENT_IP_HEADER:
        return _network_of(websocket.headers.get(CLIENT_IP_HEADER))
    if "x-forwarded-for" in websocket.headers or websocket.client is None:
        return None
    return _network_of(websocket.client.host)


def _token_ok(expected: str, given: str | None) -> bool:
    return not expected or (given is not None and hmac.compare_digest(expected.encode(), given.encode()))


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Startup / shutdown lifecycle."""
    print("[Q-Guardian OS] Backend starting...")
    print(f"[Q-Guardian OS] Planner: {llm_orchestrator.LAST_MODE}")
    tasks = [asyncio.create_task(sim.anomaly_simulator(manager)), asyncio.create_task(qdrant_memory.keep_trying_cloud())]
    yield
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    print("[Q-Guardian OS] Backend shut down.")


app = FastAPI(
    title="Q-Guardian OS",
    version="2.0.0",
    description="Stateful AI Security Operations Center — WebSocket Backend",
    lifespan=lifespan,
)


class IngestGuard:
    """Checks the token and size of a POST /ingest before its body is read. FastAPI parses
    the whole body first, so a check inside the route comes too late."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] != "/ingest" or scope["method"] != "POST":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        if not _token_ok(INGEST_TOKEN, headers.get("x-ingest-token")):
            refusal = JSONResponse({"detail": "invalid or missing X-Ingest-Token"}, status.HTTP_401_UNAUTHORIZED)
            await refusal(scope, receive, send)
            return
        limit = settings.max_ingest_bytes
        too_large = f"batch larger than {limit:,} bytes"
        declared = headers.get("content-length", "")
        if declared.isdecimal() and int(declared) > limit:
            await JSONResponse({"detail": too_large}, 413)(scope, receive, send)
            return
        received = 0

        async def receive_up_to_limit() -> Message:  # a chunked body declares no length
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > limit:
                raise HTTPException(413, too_large)
            return message

        await self.app(scope, receive_up_to_limit, send)


app.add_middleware(IngestGuard)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173", "http://localhost:3000", "http://127.0.0.1:5173",
        *[o for o in os.getenv("CORS_ORIGINS", "").split(",") if o],
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "healthy",
        "service": "Q-Guardian OS",
        "connections": len(manager.active_connections),
        "sessions": len(manager.connected_client_ids()),
        "memory_store": qdrant_memory.STORE,
        "planner": llm_orchestrator.LAST_MODE,
        "telemetry_source": "java-ingest" if time.time() - sim.LAST_INGEST_AT < sim.INGEST_TAKEOVER_SECONDS else "simulator",
    }


class IngestEvent(BaseModel):
    ts: str | None = Field(default=None, max_length=40)  # ISO 8601, or epoch seconds/milliseconds
    src_ip: str = Field(min_length=1, max_length=64)
    dst_ip: str = Field(min_length=1, max_length=64)
    protocol: str = Field(default="TCP", max_length=16)
    port: int = Field(ge=0, le=65535)
    bytes: int = Field(ge=0, le=2**53)
    flags: str | None = Field(default=None, max_length=64)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _valid_ip(cls, value: str) -> str:
        return str(ip_address(value))

    @field_validator("ts")
    @classmethod
    def _iso_timestamp(cls, value: str | None) -> str | None:
        """The UI expects ISO 8601; the Java ingester sends epoch seconds."""
        if not value:
            return None
        if value.isascii() and value.isdigit():
            seconds: float = int(value)
            if seconds > 100_000_000_000:
                seconds /= 1000
            try:
                return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
            except (OverflowError, OSError, ValueError) as e:
                raise ValueError("timestamp out of range") from e
        datetime.fromisoformat(value)
        return value


class IngestBatch(BaseModel):
    events: list[Any] = Field(max_length=1000, description="IngestEvent objects; each one is validated on its own")


MAX_REPORTED_ERRORS = 5
_deliveries: dict[str, asyncio.Task[int]] = {}  # client id -> its batch that is still being sent


async def _report_missed_events(visitor: session.Session) -> None:
    now = time.time()
    if visitor.client_id not in manager.connected_client_ids():
        return  # nobody to tell; kept until they reconnect
    if not visitor.missed_events or now - visitor.last_missed_notice < settings.missed_notice_seconds:
        return
    missed, visitor.missed_events, visitor.last_missed_notice = visitor.missed_events, 0, now
    print(f"[INGEST] Skipped {missed} events for a slow connection.")
    await manager.broadcast(agent_message(
        f"⚠️ Your connection was slow, so **{missed:,}** network events were skipped. They were not analyzed for you."))


def _validate_events(raw_events: list[Any]) -> tuple[list[RawEvent], list[dict[str, Any]]]:
    """Valid events, and the reason each other one was rejected."""
    valid: list[RawEvent] = []
    rejected: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_events):
        try:
            valid.append(cast(RawEvent, IngestEvent.model_validate(raw).model_dump()))
        except ValidationError as e:
            first = e.errors()[0]
            rejected.append({"index": index, "field": ".".join(map(str, first["loc"])), "reason": first["msg"]})
    return valid, rejected


# IngestGuard enforces the token; declaring it here documents it in the API schema.
@app.post("/ingest", dependencies=[Security(APIKeyHeader(name="X-Ingest-Token", auto_error=False))])
async def ingest(batch: IngestBatch) -> dict[str, Any]:
    """Receives parsed telemetry batches from the Java ingestion service.
    While batches keep arriving, the built-in simulator stays paused. One bad event
    doesn't cost the rest of its batch: it is counted in `rejected`."""
    events, rejected = _validate_events(batch.events)
    if rejected and not events:
        raise HTTPException(422, {"message": "every event was rejected", "errors": rejected[:MAX_REPORTED_ERRORS]})
    if events:
        sim.LAST_INGEST_AT = time.time()

    # Real telemetry is the shared network view: every connected visitor's session
    # classifies it with its own detector and blocklist. The default session always
    # does too, so the response reflects detections even with nobody watching.
    async def classify_for(client_id: str) -> int:
        visitor = session.get_or_create(client_id)
        with session.use_session(visitor):
            results = [await sim.process_event(manager, raw.copy()) for raw in events]
            await _report_missed_events(visitor)  # the browser has caught up
        return sum(bool(result.get("is_threat")) for result in results)

    threats = await classify_for(session.DEFAULT_CLIENT_ID)
    for client_id in [c for c, delivery in _deliveries.items() if delivery.done()]:
        if error := _deliveries.pop(client_id).exception():
            print(f"[INGEST] Delivery failed: {error_name(error)}")
    # A slow browser delays only its own visitor, who misses batches until the last one is through.
    for client_id in manager.connected_client_ids() - {session.DEFAULT_CLIENT_ID}:
        if client_id in _deliveries:
            session.get_or_create(client_id).missed_events += len(events)
        else:
            _deliveries[client_id] = asyncio.create_task(classify_for(client_id))
    if _deliveries:
        await asyncio.wait(_deliveries.values(), timeout=settings.ingest_wait_seconds)
    summary: dict[str, Any] = {"accepted": len(events), "threats": threats}
    if rejected:
        summary |= {"rejected": len(rejected), "errors": rejected[:MAX_REPORTED_ERRORS]}
    return summary


@app.websocket("/ws/chat")
async def ws_chat(websocket: WebSocket) -> None:
    if not _token_ok(WS_TOKEN, websocket.query_params.get("token")):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    address = _client_ip(websocket)
    if not manager.reserve(address):  # before a session exists, so a flood costs nothing more
        print("[WS] Refused a connection: too many are open.")
        await websocket.close(code=status.WS_1013_TRY_AGAIN_LATER)
        return
    try:
        await _serve_visitor(websocket, address)
    finally:
        manager.release(address)


async def _serve_visitor(websocket: WebSocket, address: str | None) -> None:
    # The browser keeps a client id in localStorage, so a reload resumes the same
    # private session; anything malformed gets a fresh one.
    client_id = session.normalize_client_id(websocket.query_params.get("client"))
    visitor = session.get_or_create(client_id)
    visitor.connections += 1
    visitor.client_ip = address
    session_id = ""
    try:
        session_id = await manager.connect(websocket, client_id)
        print(f"[WS] Client connected: {session_id} (session {client_id[:8]})")

        # Send welcome message
        with session.use_session(visitor):
            await manager.send_personal(websocket, {
                "type": "chat",
                "role": "agent",
                "content": "🛡️ Q-Guardian OS online. I'm your AI Security Operations assistant. Ask me to show live traffic, analyze threats, or mitigate attacks.",
            })
            await manager.send_personal(websocket, {"type": "agent_mode", **(visitor.agent_mode or llm_orchestrator.LAST_MODE)})
            # A reload or reconnect picks up the open case, containment rules and simulation.
            if state := session_state():
                await manager.send_personal(websocket, state)

        while True:
            try:
                message = await websocket.receive_json()
            except (json.JSONDecodeError, KeyError, UnicodeDecodeError):
                message = None  # not JSON, or a binary frame
            visitor.last_seen = time.time()
            if not session.allow_message(visitor):
                print(f"[WS] Closing {session_id}: too many messages.")
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                break
            with session.use_session(visitor):
                try:
                    await handle_ws_message(manager, websocket, session_id, message)
                except WebSocketDisconnect:
                    raise
                except Exception as e:
                    # One bad message must not cost the visitor their connection.
                    print(f"[WS] Error for {session_id}: {error_name(e)}")
                    await manager.send_error(websocket, "Something went wrong handling that. Please try again.",
                                             request_id_of(message))
    except WebSocketDisconnect:
        pass
    except Exception as e:
        print(f"[WS] Connection error for {session_id}: {error_name(e)}")
    finally:
        manager.disconnect(session_id)
        visitor.connections -= 1
        print(f"[WS] Client disconnected: {session_id}")
