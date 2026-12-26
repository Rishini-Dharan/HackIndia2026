"""Q-Guardian OS — routes WebSocket messages to workspace commands, actions or the planner."""

import time
from typing import Any

from fastapi import WebSocket

import anomaly_simulator
import llm_orchestrator
import qdrant_memory
import session
from commands import close_as_false_positive, handle_workspace_command
from connections import ConnectionManager, agent_message
from containment import clock, contain
from llm_orchestrator import plan_investigation
from models import ChatReply, WidgetReply, parse_ips, parse_replies, request_id_of
from session import current_session
from settings import settings
from workspace import (discard_pending_history, finish, finish_pending_saves, has_case, remember, remember_history,
                       reset_current_workspace, temporary_storage_note)

__all__ = ["ConnectionManager", "handle_ws_message", "reset_current_workspace", "session_state"]


def session_state() -> dict | None:
    """What a reconnecting browser needs to show, or None for an untouched session."""
    visitor = current_session()
    anomaly_simulator.expire_containment()
    if not (has_case() or visitor.blocked_ips or visitor.is_attack_active):
        return None
    return {
        "type": "session_state",
        "blockedIps": sorted(visitor.blocked_ips),
        "quarantinedIps": sorted(ip for ip, rule in visitor.containment.items() if rule.strategy == "quarantine"),
        "isSimulating": visitor.is_attack_active,
        "workspace": visitor.current_workspace if has_case() else None,
    }


async def _dismiss_case(manager: ConnectionManager, websocket: WebSocket) -> None:
    """Take the case off screen. The saved copy and any containment rules stay."""
    visitor = current_session()
    if not has_case():
        await manager.broadcast({"type": "workspace_unmount"})
        return
    case_id, source = visitor.case_id, visitor.attacker_ip
    visitor.dismissed[source] = time.time()
    reset_current_workspace()
    await manager.broadcast({"type": "workspace_unmount"})
    await manager.send_personal(websocket, agent_message(
        f"Case **{case_id}** is off screen; say *continue* to reopen the saved copy. Alerts from `{source}` are paused for "
        f"{anomaly_simulator.DISMISS_SECONDS // 60} minutes, and every other source still alerts."))
    await anomaly_simulator.open_next_pending_case(manager)


async def _clear_memory(manager: ConnectionManager, websocket: WebSocket, request_id: str | None) -> None:
    visitor = current_session()
    anomaly_simulator.unblock_all()
    anomaly_simulator.set_attack_mode(False)
    for store in (visitor.pending_cases, visitor.dismissed, visitor.false_positives, visitor.acknowledged, visitor.actions_taken,
                  visitor.detections_by_src, visitor.recent_events, visitor.recent_detections):
        store.clear()
    reset_current_workspace()
    await manager.broadcast({"type": "session_cleared"})
    # A write still in flight would bring deleted data back.
    await discard_pending_history()
    await finish_pending_saves()
    if await qdrant_memory.run_async(qdrant_memory.clear_memories):
        await manager.send_personal(websocket, agent_message("🧹 Saved cases, containment rules and the workspace were deleted."))
    else:
        await manager.send_error(websocket, "The workspace and containment rules were cleared, but your saved cases "
                                            "could **not** be deleted. Please try again.", request_id)


async def _handle_action(manager: ConnectionManager, websocket: WebSocket, session_id: str, payload: dict, request_id: str | None) -> None:
    visitor = current_session()
    action = payload.get("action")

    if action == "isolate_ip":
        await contain(manager, websocket, session_id, payload, request_id)

    elif action == "unblock_ip":
        ips, _ = parse_ips(payload.get("ips"))
        removed = anomaly_simulator.unblock_ips(ips)
        if not removed:
            await manager.send_error(websocket, "None of those addresses is contained.", request_id)
            return
        visitor.actions_taken.append(f"Containment removed from {', '.join(removed)} at {clock()}.")
        await manager.broadcast({"type": "mitigation_removed", "ips": removed})
        await manager.send_personal(websocket, agent_message(
            f"🔓 Containment removed from **{', '.join(removed)}**. Its traffic is analyzed again."))

    elif action == "simulate_attack":
        anomaly_simulator.set_attack_mode(True)
        await manager.broadcast({"type": "simulation_started"})
        await manager.send_personal(websocket, agent_message(
            f"⚡ **Attack simulation started** from `{visitor.sim_attacker}`. "
            + (f"Case **{visitor.case_id}** is still open, so this attacker's case waits until you close it."
               if visitor.case_status == "active" else
               f"A case opens after {anomaly_simulator.ALERT_MIN_DETECTIONS} detections.")))

    elif action == "stop_simulation":
        anomaly_simulator.set_attack_mode(False)
        await manager.broadcast({"type": "simulation_stopped"})
        await manager.send_personal(websocket, agent_message("🛡️ **Attack simulation stopped.**"))

    elif action in ("incident_acknowledged", "incident_isolated"):
        incident_id = str(payload.get("incidentId", ""))
        incident = next((i for i in anomaly_simulator.build_incidents() if i["id"] == incident_id), None)
        if incident is None:
            await manager.send_error(websocket, "That incident is no longer active.", request_id)
        elif action == "incident_isolated":
            await contain(manager, websocket, session_id,
                          {"ips": [incident["sourceIp"]], "notes": f"From triage {incident_id}"}, request_id)
        else:
            visitor.acknowledged.add(incident_id)
            remember(qdrant_memory.add_memory, text=f"Operator acknowledged incident {incident_id}.", category="incident_actions",
                     metadata={"session_id": session_id, "incident_id": incident_id, "action": "acknowledge"})
            await manager.send_personal(websocket, agent_message(
                f"Incident `{incident_id}` acknowledged. The source is not contained."))

    elif action == "dismiss_widget":
        widget_id = payload.get("id", "")
        layout = visitor.current_workspace.get("layout", [])
        layout[:] = [w for w in layout if w["id"] != widget_id]
        await manager.send_personal(websocket, {"type": "widget", "action": "unmount", "id": widget_id})

    elif action == "close_false_positive":  # the button from ask_before_closing
        if visitor.case_status != "active" or payload.get("caseId") != visitor.case_id:
            await manager.send_error(websocket, "That case is no longer open, so nothing was changed.", request_id)
        else:
            await close_as_false_positive(manager, websocket, str(payload.get("statement") or "Closed with the button"))

    elif action == "dismiss_case":
        await _dismiss_case(manager, websocket)

    elif action == "dynamic_form_submit":
        values = payload.get("formData")
        values = values if isinstance(values, dict) else {}
        text = ", ".join(f"{str(k)[:60]}={str(v)[:120]}" for k, v in list(values.items())[:20]) or "no values"
        saved = await finish(remember(qdrant_memory.add_memory, text=f"Operator submitted a form: {text}",
                                      category="form_submissions", metadata={"session_id": session_id}))
        if saved:
            await manager.send_personal(websocket, agent_message(
                f"Saved to this session's memory: {text}. Nothing was changed on any device." + temporary_storage_note()))
        else:
            await manager.send_error(websocket, "The form could not be saved, and nothing was changed on any device.", request_id)

    elif action == "clear_memory":
        await _clear_memory(manager, websocket, request_id)

    else:
        await manager.send_error(websocket, f"`{str(action)[:60]}` isn't connected to anything in this demo, so nothing was changed.",
                                 request_id)


async def _answer_with_planner(manager: ConnectionManager, websocket: WebSocket, session_id: str, user_text: str) -> None:
    remember_history(text=f"User asked: {user_text}", category="chat_history",
                     metadata={"session_id": session_id, "speaker": "user"})

    replies = parse_replies(await plan_investigation(user_text))
    for reply in replies:
        await manager.send_personal(websocket, reply.model_dump())
    await manager.send_personal(websocket, {"type": "agent_mode", **(current_session().agent_mode or llm_orchestrator.LAST_MODE)})

    for reply in replies:
        if isinstance(reply, ChatReply):
            text, category, extra = f"Agent answered: {reply.content}", "chat_history", {"speaker": "agent"}
        elif isinstance(reply, WidgetReply):
            text = f"Agent mounted widget: {reply.component} (ID: {reply.id})"
            category, extra = "widget_actions", {"component": reply.component}
        else:
            text, category, extra = f"Agent showed the example workspace: {reply.workspace.title}", "widget_actions", {}
        remember_history(text=text, category=category, metadata={"session_id": session_id, **extra})


async def handle_ws_message(manager: ConnectionManager, websocket: WebSocket, session_id: str, data: Any) -> None:
    """
    Route incoming WebSocket messages by type.

      - {"type": "chat", "content": "..."}     → workspace command, else the planner
      - {"type": "action", "payload": {...}}   → operator actions from the widgets
    """
    if not isinstance(data, dict):
        await manager.send_error(websocket, "Messages must be JSON objects.")
        return
    message_type = data.get("type", "")

    if message_type == "action":
        payload, request_id = data.get("payload"), request_id_of(data)
        if not isinstance(payload, dict):
            await manager.send_error(websocket, "That action was malformed.")
        elif not session.allow_action(current_session()):
            await manager.send_error(websocket, "Too many actions in a minute. Try again shortly.", request_id)
        else:
            await _handle_action(manager, websocket, session_id, payload, request_id)
        return

    if message_type != "chat":
        await manager.send_error(websocket, f"Unknown message type: `{str(message_type)[:60]}`")
        return

    content = data.get("content")
    if not isinstance(content, str):
        await manager.send_error(websocket, "Chat messages must be text.")
        return
    user_text = content.strip()
    if not user_text:
        return
    if len(user_text) > settings.max_chat_chars:
        await manager.send_error(websocket, f"That message is too long (limit {settings.max_chat_chars:,} characters).")
        return

    # Before anything reads or writes memory, changes a case or calls the LLM.
    if not session.allow_chat(current_session()):
        await manager.send_personal(websocket, agent_message(
            f"⏳ You're sending messages quickly. To keep the shared demo responsive, "
            f"each visitor gets {session.CHATS_PER_MINUTE} messages a minute. Try again shortly."))
        return

    if not await handle_workspace_command(manager, websocket, user_text):
        await _answer_with_planner(manager, websocket, session_id, user_text)
