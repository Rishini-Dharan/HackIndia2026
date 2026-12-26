"""Operator containment: apply a rule, update the case and report what was achieved."""

from datetime import datetime, timezone

from fastapi import WebSocket

import anomaly_simulator
import qdrant_memory
from connections import ConnectionManager, agent_message
from models import ContainmentRequest
from panels import widget
from session import current_session
from workspace import NEUTRALIZED, finish, remember, show_case, start_saving_case, temporary_storage_note

RESULT_TEXT = {"block": "blocked", "rate-limit": f"rate-limited to {anomaly_simulator.RATE_LIMIT_PASS:.0%}",
               "quarantine": "quarantined"}


def clock() -> str:
    return f"{datetime.now(timezone.utc):%H:%M:%S} UTC"


def _post_mitigation_workspace(request: ContainmentRequest, outcome: str) -> dict:
    visitor = current_session()
    return {
        "id": visitor.case_id,
        "title": f"Post-Mitigation Monitoring — {visitor.case_id}",
        "threatType": f"{visitor.current_workspace.get('threatType', 'Threat').removesuffix(NEUTRALIZED)}{NEUTRALIZED}",
        "status": "neutralized",
        "confidence": 0.0,
        "hypothesis": (  # past tense: a saved case outlives the rule
            f"{visitor.attacker_ip} was {RESULT_TEXT[request.strategy]} at {clock()} for {request.duration}h. "
            "Watching for traffic to return to baseline."),
        "evidence": [*visitor.last_evidence, outcome],
        "layout": [
            widget("LiveTrafficChart", "post-mitigation-traffic", title="Post-Mitigation Traffic Monitor",
                   description="Traffic after containment", mitigatedIps=request.ips),
            widget("DynamicDashboard", "blocked-threats-summary", title="Containment Summary",
                   description=f"Rules applied for case {visitor.case_id}", layoutType="cards", data=[
                       {"label": "Contained IPs", "value": str(len(request.ips))},
                       {"label": "Strategy", "value": request.strategy.upper()},
                       {"label": "Expires in", "value": f"{request.duration}h"},
                       {"label": "Scope", "value": "All traffic" if request.scope == "global" else "Internal hosts"}]),
            widget("ThreatTopology", "topology-post-mitigation", title="Network Topology — Post-Mitigation",
                   nodes=[{"id": visitor.attacker_ip, "type": "attacker", "label": f"{visitor.attacker_ip} (contained)", "severity": "low"},
                          {"id": visitor.victim_ip, "type": "clean", "label": visitor.victim_ip, "severity": "low"}],
                   edges=[{"source": visitor.attacker_ip, "target": visitor.victim_ip, "attackType": "Contained", "bandwidth": 0}]),
        ],
    }


async def contain(manager: ConnectionManager, websocket: WebSocket, session_id: str, payload: dict, request_id: str | None = None) -> None:
    visitor = current_session()
    try:
        request = ContainmentRequest.parse(payload)
    except ValueError as e:
        await manager.send_error(websocket, f"Nothing was contained: {e}.", request_id)
        return
    addresses, result = ", ".join(request.ips), RESULT_TEXT[request.strategy]

    # All state changes happen before the first await (see workspace.py): an attacker
    # that appears while this case is being saved must get its own case.
    case_id, attacker = visitor.case_id, visitor.attacker_ip
    case_open = visitor.case_status == "active"
    anomaly_simulator.block_ips(request.ips, request.strategy, request.duration, request.scope)
    # A neutralized case can be contained again, for example after its rule ended.
    contained_case = (case_open and attacker in visitor.blocked_ips) or (
        visitor.case_status == "neutralized" and attacker in request.ips)
    outcome = f"{addresses} {result} at {clock()} for {request.duration}h ({request.scope} scope)."
    visitor.actions_taken.append(outcome + (f" Notes: {request.notes}" if request.notes else ""))
    simulation_over = visitor.is_attack_active and visitor.sim_attacker in visitor.blocked_ips
    if simulation_over:
        visitor.is_attack_active = False
    saving = None
    if contained_case:
        visitor.current_workspace = _post_mitigation_workspace(request, outcome)
        visitor.case_status = "neutralized"
        visitor.last_evidence = visitor.current_workspace["evidence"]
        saving = start_saving_case("neutralized", strategy=request.strategy, resolved=True,
                                   notes=f"{addresses} {result}. {request.notes}".strip())
    remember(qdrant_memory.add_memory,
             text=f"Operator applied '{request.strategy}' to {addresses} for {request.duration}h. Notes: {request.notes}",
             category="mitigation_actions",
             metadata={"session_id": session_id, "ips": request.ips, "strategy": request.strategy})

    await manager.broadcast({"type": "mitigation_applied", "blockedIps": request.ips, "strategy": request.strategy,
                             "requestId": request_id, "timestamp": datetime.now(timezone.utc).isoformat()})
    if simulation_over:
        await manager.broadcast({"type": "simulation_stopped"})

    summary = (f"✅ **Containment applied**\n\n**IPs:** {addresses}\n**Result:** {result} for {request.duration}h, "
               f"{'all traffic' if request.scope == 'global' else 'traffic to internal hosts only'}.")
    if saving is not None:
        await show_case(manager)
        saved = await finish(saving)
        await manager.send_personal(websocket, agent_message(summary + (
            f"\n\nCase **{case_id}** is marked as neutralized and saved.{temporary_storage_note()}" if saved else
            f"\n\nCase **{case_id}** is marked as neutralized.\n\n⚠️ It could not be saved to memory, so a restart would lose it.")))
        await anomaly_simulator.open_next_pending_case(manager)
    elif case_open:
        await manager.send_personal(websocket, agent_message(
            summary + f"\n\n⚠️ Case **{case_id}** is still open: its attacker `{attacker}` is not contained."))
    else:
        await manager.send_personal(websocket, agent_message(summary))
