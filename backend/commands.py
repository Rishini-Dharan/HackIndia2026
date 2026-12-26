"""
Chat commands that act on the workspace.

The ones that change case state match a whole request, never a word inside one. See
verdicts.py for closing a case as a false positive.
"""

import re
import time
import uuid

from fastapi import WebSocket

import anomaly_simulator
from connections import ConnectionManager, agent_message
from containment import clock
from models import parse_ips
from panels import comparison_panel, report_panel, show_panel, source_panel, widget
from session import current_session
from verdicts import classify_verdict
from workspace import finish, has_case, restore_latest_investigation, show_case, start_saving_case, temporary_storage_note

_LEAD_IN = r"^\s*(?:(?:please|ok|okay|yes|yeah|no|confirmed|actually|hey)\b[\s,.:!]*)*"
_POLITE = r"(?:(?:can|could|would|will) you\s+(?:please\s+)?)?"
_RESUME = re.compile(
    rf"{_LEAD_IN}(?:"
    rf"{_POLITE}(?:continue|resume|reopen|restore)"
    rf"(?:\s+(?:the|my|our|last|latest|previous|saved|open|yesterday['’]?s|this|that))*"
    rf"(?:\s+(?:investigation|case|session|work))?(?:\s+INV-[\d-]+)?(?:\s+(?:from\s+)?(?:yesterday|earlier|before|where we left off))?"
    rf"|(?:{_POLITE}(?:show|open|load|bring up|go back to)\s+(?:me\s+)?)?(?:the\s+|my\s+|our\s+)?"
    rf"(?:last|latest|previous|yesterday['’]?s)\s+(?:investigation|case)"
    rf")(?:\s+please)?[\s.!?]*$", re.I)
_REPORT = re.compile(r"^\s*(please\s+)?(an?\s+|the\s+)?(executive |incident |summary )*report\s*[.!]*\s*$"
                     r"|\b(generate|create|write|make|give|show|compile|draft|prepare|build|export)\b.*\breports?\b", re.I)
_COMPARE = re.compile(r"\b(compare|comparison)\b", re.I)
_HIDE_TOPOLOGY = re.compile(r"\bhide\b.*\b(graph|topology|network)\b", re.I)
_INVESTIGATE_IP = re.compile(r"^\s*investigate\s+([0-9a-fA-F:.]+)\s*$", re.I)


def is_resume_command(text: str) -> bool:
    return bool(_RESUME.match(text))


async def close_as_false_positive(manager: ConnectionManager, websocket: WebSocket, operator_text: str) -> None:
    visitor = current_session()
    if not has_case():
        await manager.send_personal(websocket, agent_message("There is no open case to mark as a false positive."))
        return
    if visitor.case_status == "false_positive":
        await manager.send_personal(websocket, agent_message(f"Case **{visitor.case_id}** is already closed as a false positive."))
        return
    # State first, then awaits (see workspace.py).
    case_id, source = visitor.case_id, visitor.attacker_ip
    minutes = anomaly_simulator.DISMISS_SECONDS // 60
    visitor.case_status = "false_positive"
    visitor.dismissed[source] = time.time()
    visitor.false_positives.add(source)
    visitor.actions_taken.append(f"Closed as a false positive by the operator at {clock()}.")
    original = [e for e in visitor.last_evidence if not e.startswith("Operator verdict")]
    visitor.last_evidence = [f"Operator verdict: \"{operator_text[:200]}\"", *original]
    visitor.current_workspace.update(
        title=f"Closed as a false positive: {case_id}", threatType="False Positive", confidence=0.0,
        status="false_positive", evidence=visitor.last_evidence,
        hypothesis=f"The operator judged the activity from {source} to be legitimate.",
        layout=[
            widget("LiveTrafficChart", "traffic-ransomware", title="Live traffic", description="All sources"),
            widget("DynamicDashboard", "case-verdict", title="Case verdict", description="Decided by the operator",
                   layoutType="cards", data=[
                       {"label": "Case", "value": case_id}, {"label": "Verdict", "value": "False positive"},
                       {"label": "Source", "value": source}, {"label": "Alerts paused", "value": f"{minutes} min"}]),
        ],
    )
    still_blocked = source in visitor.blocked_ips
    saving = start_saving_case("resolved_false_positive", notes="Closed as a false positive by the operator.", resolved=True)

    await show_case(manager)
    saved = await finish(saving)
    await manager.send_personal(websocket, agent_message(
        f"🕵️ **Case {case_id} closed as a false positive.**\n\n"
        f"This is your verdict; I did not verify it independently. Alerts from `{source}` are paused for "
        f"{minutes} minutes, and every other source still alerts."
        + (f"\n\n`{source}` is still contained. Unblock it from the topology map if it should have access." if still_blocked else "")
        + (temporary_storage_note() if saved else "\n\n⚠️ The verdict could not be saved to memory, so a restart would lose it.")))
    await anomaly_simulator.open_next_pending_case(manager)


async def ask_before_closing(manager: ConnectionManager, websocket: WebSocket, operator_text: str) -> None:
    """An unclear verdict changes nothing until the operator presses the button."""
    visitor = current_session()
    await manager.send_personal(websocket, agent_message(
        f"I haven't changed anything yet. Do you want to close **{visitor.case_id}** as a false positive?"))
    await manager.send_personal(websocket, {
        "type": "widget", "action": "mount", "component": "VerdictPrompt", "id": f"verdict-{uuid.uuid4().hex[:6]}",
        "props": {"title": "Close this case?", "description": f"Traffic from {visitor.attacker_ip}",
                  "caseId": visitor.case_id, "source": visitor.attacker_ip, "statement": operator_text[:200],
                  "pauseMinutes": anomaly_simulator.DISMISS_SECONDS // 60}})


async def handle_workspace_command(manager: ConnectionManager, websocket: WebSocket, text: str) -> bool:
    """Commands answered from session state. Returns False to let the planner answer."""
    visitor = current_session()
    verdict = classify_verdict(text, visitor.case_id, visitor.attacker_ip)
    if verdict == "ask" and visitor.case_status == "active":
        await ask_before_closing(manager, websocket, text)
    elif verdict == "close":
        await close_as_false_positive(manager, websocket, text)
    elif is_resume_command(text) and await restore_latest_investigation(manager, websocket):
        pass
    elif _COMPARE.search(text):
        await show_panel(manager, websocket, comparison_panel(), "📊 Compared the flagged source with the rest of the recent traffic.")
    elif _HIDE_TOPOLOGY.search(text) and has_case():
        workspace = current_session().current_workspace
        workspace["layout"] = [w for w in workspace.get("layout", []) if w["component"] != "ThreatTopology"]
        await manager.send_personal(websocket, agent_message("👁️ Hid the network topology."))
        await show_case(manager, websocket)
    elif _REPORT.search(text) and not re.search(r"\?\s*$", text):
        await show_panel(manager, websocket, report_panel(), "📝 Report generated from this session's detections and actions.")
    elif (m := _INVESTIGATE_IP.match(text)) and (ips := parse_ips([m.group(1)])[0]):
        await show_panel(manager, websocket, source_panel(ips[0]), f"🔎 Recent activity for `{ips[0]}`.")
    else:
        return False
    return True
