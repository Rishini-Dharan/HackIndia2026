"""
The investigation workspace: building it from a detection, saving it and reopening it.

Rule for everything that changes a case: finish the change before the first `await`.
asyncio only switches tasks at an await, so no other task can see or overwrite a
half-changed case.
"""

import asyncio
import copy
import re
from concurrent.futures import Future
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, TypeVar

from fastapi import WebSocket
from pydantic import ValidationError

import qdrant_memory
from connections import ConnectionManager, agent_message
from models import ClassifiedEvent, SavedCase
from session import current_session

T = TypeVar("T")
NEUTRALIZED = " (Neutralized)"  # suffix of a contained case's threat type

TEMPLATE_EVIDENCE = ["No live detection yet: workspace opened from the demo template."]

# Addresses baked into the demo template. A live detection swaps in its own.
TEMPLATE_ATTACKER, TEMPLATE_VICTIM = "45.33.12.99", "192.168.1.10"
TEMPLATE_CASE_ID = "INV-412"

HYPOTHESES = {
    "Ransomware": "External endpoint {src} is pushing bulk SMB transfers to {dst}, consistent with ransomware lateral movement.",
    "DDoS": "{src} is flooding {dst} with a high connection rate on a single service.",
    "PortScan": "{src} is probing many services on {dst}, consistent with reconnaissance.",
    "BruteForce": "{src} is making repeated SSH connections to {dst}, consistent with password guessing.",
    "Exploit": "{src} is sending flows to {dst} that match known exploit traffic.",
    "Fuzzing": "{src} is sending malformed or randomized input to {dst}, consistent with fuzzing.",
    "GenericAttack": "{src} is sending {dst} traffic the detector scores as an attack; the family model calls it generic.",
}


# Whole addresses only: "192.168.1.10" must not match inside "192.168.1.100".
_TEMPLATE_VALUES = re.compile(
    r"(?<![\w.])(?:" + "|".join(map(re.escape, (TEMPLATE_ATTACKER, TEMPLATE_VICTIM, TEMPLATE_CASE_ID))) + r")(?!\w|\.\d)")


def retarget(obj: Any) -> Any:
    """Fill the demo template with the live attacker, victim and case id. Only for
    template content: real data may legitimately contain the same addresses."""
    live = {TEMPLATE_ATTACKER: current_session().attacker_ip, TEMPLATE_VICTIM: current_session().victim_ip, TEMPLATE_CASE_ID: current_session().case_id}
    if isinstance(obj, str):
        return _TEMPLATE_VALUES.sub(lambda m: live[m.group(0)], obj)
    if isinstance(obj, list):
        return [retarget(v) for v in obj]
    if isinstance(obj, dict):
        return {k: retarget(v) for k, v in obj.items()}
    return obj


def has_case() -> bool:
    """Whether a real case (not the demo template) is on screen."""
    return bool(current_session().case_status)


def _evidence_from(event: ClassifiedEvent) -> list[str]:
    return [
        f"{event['bytes']:,} bytes from {event['src_ip']} to {event['dst_ip']}:{event['port']} ({event['protocol']}).",
        f"Classified as {event['attack_type']} with score {event['score']} by `{event['detector']}`.",
        f"Severity {event['severity']}; first seen {event['ts']}.",
        *([f"MITRE ATT&CK {m['id']} {m['name']} ({m['tactic']})."] if (m := event.get("mitre")) else []),
    ]


def reset_current_workspace(event: ClassifiedEvent | None = None) -> None:
    """Build the investigation workspace. With a detection event, the evidence,
    confidence, hypothesis and node addresses come from that event instead of the template."""
    visitor = current_session()
    _build_template_workspace()
    if not event:
        visitor.attacker_ip, visitor.victim_ip, visitor.case_id = TEMPLATE_ATTACKER, TEMPLATE_VICTIM, TEMPLATE_CASE_ID
        visitor.last_evidence = list(TEMPLATE_EVIDENCE)
        visitor.case_status = ""
        return
    visitor.attacker_ip, visitor.victim_ip = event["src_ip"], event["dst_ip"]
    # Two cases can open within one second, so repeat ids get a suffix.
    base, previous = f"INV-{datetime.now(timezone.utc):%m%d-%H%M%S}", visitor.last_case_id
    if previous == base or previous.startswith(base + "-"):
        base = f"{base}-{int(previous[len(base) + 1:] or 1) + 1}"
    visitor.case_id = visitor.last_case_id = base
    visitor.case_status = "active"
    visitor.actions_taken = []
    workspace = visitor.current_workspace = retarget(visitor.current_workspace)
    visitor.last_evidence = _evidence_from(event)
    workspace["evidence"] = visitor.last_evidence
    workspace["status"] = "active"
    workspace["confidence"] = round(event["score"] * 100, 1)
    workspace["threatType"] = event["attack_type"]
    # The template is ransomware-themed; every attack-type label in its widgets
    # must name the detected attack instead.
    for widget in workspace.get("layout", []):
        props = widget.get("props", {})
        if "attackType" in props:
            props["attackType"] = event["attack_type"]
        for edge in props.get("edges", []):
            edge["attackType"] = event["attack_type"]
        if widget["component"] == "LiveTrafficChart":
            where = f"port {event['port']}" if event["port"] else event["protocol"]
            props["title"] = f"Traffic from {event['src_ip']} ({where})"
            props["description"] = f"{event['protocol']} traffic from the flagged source"
        elif widget["component"] == "ThreatTopology":
            props["title"] = f"{event['attack_type']} blast radius"
    workspace["title"] = f"{event['attack_type']} investigation"
    template = HYPOTHESES.get(event["attack_type"] or "", "{src} triggered a {kind} detection against {dst}.")
    workspace["hypothesis"] = template.format(src=visitor.attacker_ip, dst=visitor.victim_ip, kind=event["attack_type"])
    visitor.hypothesis = workspace["hypothesis"]


def _build_template_workspace() -> None:
    current_session().current_workspace = {
        "id": "INV-412",
        "title": "Ransomware Lateral Movement Case",
        "threatType": "Ransomware",
        "confidence": 98.0,
        "hypothesis": "Compromised external endpoint (45.33.12.99) is pushing SMB lateral movement anomalies to encrypt network files.",
        "evidence": [
            "Unusually high bytes transfer (65,535 bytes) on SMB port 445.",
            "Repeated connections from high-risk external subnet.",
            "Waiting for a live detection to replace this template evidence."
        ],
        "layout": [
            {
                "component": "LiveTrafficChart",
                "id": "traffic-ransomware",
                "props": {
                    "title": "Active Traffic Spike (Port 445)",
                    "description": "SMB traffic from the flagged source"
                }
            },
            {
                "component": "ThreatTopology",
                "id": "topology-ransomware",
                "props": {
                    "title": "Ransomware Blast Radius",
                    "nodes": [
                        {"id": "45.33.12.99", "type": "attacker", "label": "45.33.12.99 (Attacker Node)", "severity": "critical"},
                        {"id": "192.168.1.10", "type": "victim", "label": "192.168.1.10 (Compromised Host)", "severity": "high"},
                        {"id": "192.168.1.1", "type": "clean", "label": "Gateway", "severity": "low"}
                    ],
                    "edges": [
                        {"source": "45.33.12.99", "target": "192.168.1.10", "attackType": "Ransomware", "bandwidth": 65535}
                    ]
                }
            },
            {
                "component": "MitigationAction",
                "id": "mitigate-ransomware",
                "props": {
                    "title": "Containment Controls",
                    "description": "Select isolation scope and execute block rules",
                    "threatIps": ["45.33.12.99"],
                    "attackType": "Ransomware",
                    "severity": "critical",
                    "blockDurationHours": 48,
                    "scope": "global"
                }
            }
        ]
    }


async def show_case(manager: ConnectionManager, websocket: WebSocket | None = None) -> None:
    """Send the case as it is now, never an older copy held across an await."""
    if not has_case():
        return
    message = {"type": "workspace_mount", "workspace": current_session().current_workspace}
    if websocket is None:
        await manager.broadcast(message)
    else:
        await manager.send_personal(websocket, message)


# ── Saving ───────────────────────────────────────────────────────

_background_tasks: set[asyncio.Task] = set()  # the event loop keeps only weak references


def remember(fn: Callable[..., T], *args: Any, **kwargs: Any) -> Future[T]:
    """Start a memory write now. Restore and delete wait for writes started this way."""
    pending = current_session().pending_saves
    future = qdrant_memory.submit(fn, *args, **kwargs)
    pending.add(future)
    future.add_done_callback(pending.discard)
    return future


async def finish(future: Future[T]) -> T:
    """Wait for a write. Cancelling the wait does not cancel the write."""
    return await asyncio.shield(asyncio.wrap_future(future))


async def finish_pending_saves() -> None:
    for future in list(current_session().pending_saves):
        await finish(future)


def temporary_storage_note() -> str:
    """Added to "saved" messages while the cloud store is unreachable."""
    return ("\n\n⚠️ Cloud storage is unreachable, so this is kept in temporary memory until it returns. "
            "A restart before then would lose it.") if qdrant_memory.storage_is_temporary() else ""


def _next_save_time() -> datetime:
    """Now, but always later than this visitor's previous save. The clock can return the same
    value twice, and "latest case" must not depend on a tie."""
    visitor = current_session()
    visitor.last_save_time = max(datetime.now(timezone.utc), visitor.last_save_time + timedelta(microseconds=1))
    return visitor.last_save_time


def start_saving_case(status: str, *, strategy: str = "pending", notes: str = "", resolved: bool = False) -> Future[bool]:
    """Snapshot the open case now and write it to Qdrant in a worker thread. The result
    is False when the write failed."""
    visitor = current_session()
    workspace = copy.deepcopy(visitor.current_workspace)
    return remember(
        qdrant_memory.add_investigation,
        case_id=visitor.case_id, status=status, evidence=list(visitor.last_evidence),
        hypothesis=workspace.get("hypothesis", ""), strategy=strategy, notes=notes, resolved=resolved,
        actions_taken=list(visitor.actions_taken), threat_confidence=workspace.get("confidence", 0.0),
        widgets_open=[w["component"] for w in workspace.get("layout", [])],
        workspace={**workspace, "attackerIp": visitor.attacker_ip, "victimIp": visitor.victim_ip,
                   "originalHypothesis": visitor.hypothesis},
        # Taken here, not when the write lands, so "latest" follows the order of events.
        timestamp=_next_save_time().isoformat(),
    )


def warn_if_unsaved(manager: ConnectionManager, future: Future[bool], case_id: str) -> None:
    """Tell the visitor later if a background save fails."""
    async def watch() -> None:
        if not await finish(future):
            await manager.broadcast(agent_message(
                f"⚠️ Case **{case_id}** could not be saved to memory. It stays on screen, but a restart would lose it."))
    task = asyncio.create_task(watch())
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


def _rule_ended_note(source: str) -> str:
    return f"{source} was contained earlier. That rule has ended, so its traffic is analyzed again."


def describe_saved_case(saved: dict) -> str:
    """What a saved case is about, and whether its source is contained now. The saved
    hypothesis of a contained case describes a rule that may be gone."""
    snapshot = saved.get("workspace") or {}
    source = snapshot.get("attackerIp")
    if saved.get("status") != "neutralized" or not source:
        return saved.get("hypothesis", "")
    contained = source in current_session().blocked_ips
    return f"{snapshot.get('originalHypothesis') or ''} {f'{source} is contained now.' if contained else _rule_ended_note(source)}".strip()


def end_containment() -> bool:
    """Call when a containment rule ended or a case was restored. If the case still shows its
    source as contained but no rule is left, say so and offer a new one. True when it changed."""
    visitor = current_session()
    workspace, source = visitor.current_workspace, visitor.attacker_ip
    if visitor.case_status != "neutralized" or source in visitor.blocked_ips:
        return False
    note = _rule_ended_note(source)
    workspace["status"] = "containment_ended"
    workspace["threatType"] = workspace["threatType"].removesuffix(NEUTRALIZED)
    workspace["title"] = f"Containment ended: {visitor.case_id}"
    workspace["hypothesis"] = f"{visitor.hypothesis} {note}"  # the saved text may say it is blocked
    workspace["layout"] = [
        {"component": "LiveTrafficChart", "id": "restored-traffic",
         "props": {"title": f"Traffic from {source}", "description": "Traffic since the containment ended"}},
        {"component": "MitigationAction", "id": "restored-containment",
         "props": {"title": "Contain again", "description": note, "threatIps": [source], "severity": "high",
                   "attackType": workspace["threatType"], "blockDurationHours": 24, "scope": "global"}},
    ]
    return True


async def restore_latest_investigation(manager: ConnectionManager, websocket: WebSocket) -> bool:
    """Reopen the most recently saved case exactly as it was stored. Returns False
    when nothing restorable is saved, so the planner can answer instead."""
    visitor = current_session()
    saved, unavailable = None, False
    if visitor.case_status != "active":
        await finish_pending_saves()
        try:
            saved = await qdrant_memory.run_async(qdrant_memory.get_latest_investigation)
        except qdrant_memory.MemoryUnavailable:
            unavailable = True
    if visitor.case_status == "active":  # already open, or opened while memory was read
        await manager.send_personal(websocket, agent_message(f"Case **{visitor.case_id}** is already open."))
        await show_case(manager, websocket)
        return True
    if unavailable:
        await manager.send_error(websocket, "Your saved cases can't be read right now, so I can't tell whether there is one "
                                            "to reopen. Please try again in a minute.")
        return True
    try:
        case = SavedCase.model_validate(saved)
    except ValidationError:
        return False  # nothing saved, or a case from before snapshots were stored

    workspace = visitor.current_workspace = case.workspace.model_dump()
    visitor.last_evidence = case.evidence or visitor.last_evidence
    visitor.actions_taken = list(case.actions_taken)
    visitor.case_id = case.case_id
    visitor.case_status = "false_positive" if case.status == "resolved_false_positive" else case.status
    workspace["status"] = visitor.case_status
    visitor.hypothesis = workspace.pop("originalHypothesis", None) or case.workspace.hypothesis
    # Snapshots saved before the addresses were stored carry them in the topology panel.
    edges = [edge for w in workspace["layout"] for edge in w["props"].get("edges") or []]
    visitor.attacker_ip = workspace.pop("attackerIp", None) or (edges[0]["source"] if edges else visitor.attacker_ip)
    visitor.victim_ip = workspace.pop("victimIp", None) or (edges[0]["target"] if edges else visitor.victim_ip)
    end_containment()
    saved_at = case.timestamp[:19].replace("T", " ") or "earlier"
    await manager.send_personal(websocket, agent_message(
        f"Restored **{case.case_id}** from Qdrant memory (saved {saved_at} UTC, status **{case.status}**).\n\n"
        f"**Hypothesis:** {workspace['hypothesis']}\n\n**Last step:** {case.notes}"))
    await show_case(manager, websocket)
    return True
