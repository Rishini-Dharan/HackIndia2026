"""WebSocket connections, grouped by visitor."""

import asyncio
import uuid
from collections import Counter
from collections.abc import Mapping
from typing import Any

from fastapi import WebSocket

from models import ChatMessage
from session import current_session
from settings import settings


def agent_message(text: str) -> ChatMessage:
    return {"type": "chat", "role": "agent", "content": text}


class ConnectionManager:
    """WebSocket connections, grouped by the visitor's client id. Inside a session
    context, broadcast() reaches only that visitor's tabs."""

    def __init__(self) -> None:
        self.active_connections: dict[str, WebSocket] = {}
        self.owner: dict[str, str] = {}  # connection id -> client id
        self.open_slots = 0
        self.slots_by_address: Counter[str] = Counter()
        self._closing: set[asyncio.Task] = set()  # the event loop keeps only weak references

    def reserve(self, address: str | None) -> bool:
        """Take a connection slot, or return False when the server or this address is full.
        Without a known address only the total applies. Pair every success with release()."""
        if self.open_slots >= settings.max_connections:
            return False
        if address:
            if self.slots_by_address[address] >= settings.max_connections_per_ip:
                return False
            self.slots_by_address[address] += 1
        self.open_slots += 1
        return True

    def release(self, address: str | None) -> None:
        self.open_slots -= 1
        if address:
            self.slots_by_address[address] -= 1
            if not self.slots_by_address[address]:
                del self.slots_by_address[address]

    async def connect(self, websocket: WebSocket, client_id: str) -> str:
        await websocket.accept()
        conn_id = str(uuid.uuid4())[:8]
        self.active_connections[conn_id] = websocket
        self.owner[conn_id] = client_id
        return conn_id

    def disconnect(self, conn_id: str) -> None:
        self.active_connections.pop(conn_id, None)
        self.owner.pop(conn_id, None)

    def connected_client_ids(self) -> set[str]:
        return set(self.owner.values())

    async def _send(self, websocket: WebSocket, message: Mapping[str, Any]) -> None:
        """A browser that stops reading would otherwise hold up its sender until the
        server's ping gives up on it, about 40 seconds later."""
        try:
            async with asyncio.timeout(settings.send_timeout_seconds):
                await websocket.send_json(message)
        except TimeoutError:
            print("[WS] Closing a connection that stopped reading.")
            for conn_id in [c for c, ws in self.active_connections.items() if ws is websocket]:
                self.disconnect(conn_id)
            # Closing waits for the same browser, so nobody waits for it.
            task = asyncio.create_task(self._close(websocket))
            self._closing.add(task)
            task.add_done_callback(self._closing.discard)
            raise

    @staticmethod
    async def _close(websocket: WebSocket) -> None:
        try:
            await websocket.close(code=1013)  # try again later
        except Exception as e:
            print(f"[WS] Close failed: {type(e).__name__}")

    async def send_personal(self, websocket: WebSocket, message: Mapping[str, Any]) -> None:
        try:
            await self._send(websocket, message)
        except Exception as e:
            # Usually a closed tab; the receive loop cleans the connection up.
            print(f"[WS] Send failed: {type(e).__name__}")

    async def send_error(self, websocket: WebSocket, text: str, request_id: str | None = None) -> None:
        """A request that did nothing. The id lets the widget that sent it stop waiting."""
        await self.send_personal(websocket, {"type": "action_error", "content": f"⚠️ {text}", "requestId": request_id})

    async def broadcast(self, message: Mapping[str, Any]) -> None:
        """Send to the active session's connections."""
        client_id = current_session().client_id
        disconnected = []
        for conn_id, websocket in list(self.active_connections.items()):
            if self.owner.get(conn_id) != client_id:
                continue
            try:
                await self._send(websocket, message)
            except Exception:
                disconnected.append(conn_id)
        for conn_id in disconnected:
            self.disconnect(conn_id)
