"""WebSocket connections, grouped by visitor."""

import uuid
from collections.abc import Mapping
from typing import Any

from fastapi import WebSocket

from models import ChatMessage
from session import current_session


def agent_message(text: str) -> ChatMessage:
    return {"type": "chat", "role": "agent", "content": text}


class ConnectionManager:
    """WebSocket connections, grouped by the visitor's client id. Inside a session
    context, broadcast() reaches only that visitor's tabs."""

    def __init__(self) -> None:
        self.active_connections: dict[str, WebSocket] = {}
        self.owner: dict[str, str] = {}  # connection id -> client id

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

    async def send_personal(self, websocket: WebSocket, message: Mapping[str, Any]) -> None:
        try:
            await websocket.send_json(message)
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
                await websocket.send_json(message)
            except Exception:
                disconnected.append(conn_id)
        for conn_id in disconnected:
            self.disconnect(conn_id)
