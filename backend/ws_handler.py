"""
Q-Guardian OS — WebSocket Connection Manager & Message Handler
"""

import copy
import re
import time
import uuid
from datetime import datetime, timezone
from ipaddress import ip_address

from fastapi import WebSocket

import anomaly_simulator
import llm_orchestrator
import qdrant_memory
import session
from llm_orchestrator import plan_investigation
from session import S

# Global Active Workspace state tracking for dynamic modifications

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


def retarget(obj):
    """Fill the demo template with the live attacker, victim and case id. Only for
    template content: real data may legitimately contain the same addresses."""
    live = {TEMPLATE_ATTACKER: S().attacker_ip, TEMPLATE_VICTIM: S().victim_ip, TEMPLATE_CASE_ID: S().case_id}
    if isinstance(obj, str):
        return _TEMPLATE_VALUES.sub(lambda m: live[m.group(0)], obj)
    if isinstance(obj, list):
        return [retarget(v) for v in obj]
    if isinstance(obj, dict):
        return {k: retarget(v) for k, v in obj.items()}
    return obj


def has_case() -> bool:
    """Whether a real case (not the demo template) is on screen."""
    return bool(S().case_status)


def _agent(text: str) -> dict:
    return {"type": "chat", "role": "agent", "content": text}


def _evidence_from(event: dict) -> list[str]:
    return [
        f"{event['bytes']:,} bytes from {event['src_ip']} to {event['dst_ip']}:{event['port']} ({event['protocol']}).",
        f"Classified as {event['attack_type']} with score {event['score']} by `{event['detector']}`.",
        f"Severity {event['severity']}; first seen {event['ts']}.",
        *([f"MITRE ATT&CK {m['id']} {m['name']} ({m['tactic']})."] if (m := event.get("mitre")) else []),
    ]


def reset_current_workspace(event: dict | None = None):
    """Build the investigation workspace. With a detection event, the evidence,
    confidence, hypothesis and node addresses come from that event instead of the template."""
    _build_template_workspace()
    if not event:
        S().attacker_ip, S().victim_ip, S().case_id = TEMPLATE_ATTACKER, TEMPLATE_VICTIM, TEMPLATE_CASE_ID
        S().last_evidence = list(TEMPLATE_EVIDENCE)
        S().case_status = ""
        return
    S().attacker_ip, S().victim_ip = event["src_ip"], event["dst_ip"]
    # Two cases can open within one second, so repeat ids get a suffix.
    base, previous = f"INV-{datetime.now(timezone.utc):%m%d-%H%M%S}", S().last_case_id
    if previous == base or previous.startswith(base + "-"):
        base = f"{base}-{int(previous[len(base) + 1:] or 1) + 1}"
    S().case_id = S().last_case_id = base
    S().case_status = "active"
    S().actions_taken = []
    S().current_workspace = retarget(S().current_workspace)
    S().last_evidence = _evidence_from(event)
    S().current_workspace["evidence"] = S().last_evidence
    S().current_workspace["status"] = "active"
    S().current_workspace["confidence"] = round(event["score"] * 100, 1)
    S().current_workspace["threatType"] = event["attack_type"]
    # The template is ransomware-themed; every attack-type label in its widgets
    # must name the detected attack instead.
    for widget in S().current_workspace.get("layout", []):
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
    S().current_workspace["title"] = f"{event['attack_type']} investigation"
    template = HYPOTHESES.get(event["attack_type"], "{src} triggered a {kind} detection against {dst}.")
    S().current_workspace["hypothesis"] = template.format(src=S().attacker_ip, dst=S().victim_ip, kind=event["attack_type"])
    S().hypothesis = S().current_workspace["hypothesis"]


def _build_template_workspace():
    S().current_workspace = {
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




async def save_case(status: str, *, strategy: str = "pending", notes: str = "", resolved: bool = False):
    """Snapshot the open case to Qdrant so it can be reopened exactly as it is now."""
    s = S()
    workspace = copy.deepcopy(s.current_workspace)
    await qdrant_memory.run_async(
        qdrant_memory.add_investigation,
        case_id=s.case_id, status=status, evidence=list(s.last_evidence),
        hypothesis=workspace.get("hypothesis", ""), strategy=strategy, notes=notes, resolved=resolved,
        actions_taken=list(s.actions_taken), threat_confidence=workspace.get("confidence", 0.0),
        widgets_open=[w["component"] for w in workspace.get("layout", [])],
        workspace={**workspace, "attackerIp": s.attacker_ip, "victimIp": s.victim_ip, "originalHypothesis": s.hypothesis},
    )


async def restore_latest_investigation(manager, websocket) -> bool:
    """Reopen the most recently saved case exactly as it was stored. Returns False
    when nothing restorable is saved, so the planner can answer instead."""
    case = await qdrant_memory.run_async(qdrant_memory.get_latest_investigation)
    if not case or not case.get("workspace"):
        return False
    s = S()
    workspace = s.current_workspace = case["workspace"]
    s.last_evidence = case.get("evidence") or s.last_evidence
    s.actions_taken = list(case.get("actions_taken") or [])
    s.case_id = case["case_id"]
    s.case_status = {"resolved_false_positive": "false_positive"}.get(case.get("status"), case.get("status") or "active")
    workspace["status"] = s.case_status
    s.hypothesis = workspace.pop("originalHypothesis", None) or workspace.get("hypothesis", "")
    # Snapshots saved before the addresses were stored carry them in the topology panel.
    edges = [e for w in workspace.get("layout", []) for e in w.get("props", {}).get("edges") or []]
    s.attacker_ip = workspace.pop("attackerIp", None) or (edges[0]["source"] if edges else s.attacker_ip)
    s.victim_ip = workspace.pop("victimIp", None) or (edges[0]["target"] if edges else s.victim_ip)
    s.proactive_triggered = s.case_status == "active"
    await manager.send_personal(websocket, {
        "type": "chat",
        "role": "agent",
        "content": (
            f"Restored **{case['case_id']}** from Qdrant memory (saved {case.get('timestamp', 'earlier')[:19].replace('T', ' ')} UTC, "
            f"status **{case.get('status')}**).\n\n**Hypothesis:** {case.get('hypothesis', '')}\n\n"
            f"**Last step:** {case.get('notes', '')}"
        ),
    })
    await manager.send_personal(websocket, {"type": "workspace_mount", "workspace": S().current_workspace})
    return True


class ConnectionManager:
    """WebSocket connections, grouped by the visitor's client id. Inside a session
    context, broadcast() reaches only that visitor's tabs; outside one, everyone."""

    def __init__(self):
        self.active_connections: dict[str, WebSocket] = {}
        self.owner: dict[str, str] = {}  # connection id -> client id

    async def connect(self, websocket: WebSocket, client_id: str) -> str:
        await websocket.accept()
        conn_id = str(uuid.uuid4())[:8]
        self.active_connections[conn_id] = websocket
        self.owner[conn_id] = client_id
        return conn_id

    def disconnect(self, conn_id: str):
        self.active_connections.pop(conn_id, None)
        self.owner.pop(conn_id, None)

    def connected_client_ids(self) -> set[str]:
        return set(self.owner.values())

    async def send_personal(self, websocket: WebSocket, message: dict):
        try:
            await websocket.send_json(message)
        except Exception:
            pass

    async def send_error(self, websocket: WebSocket, text: str):
        """A request that did nothing. The type lets a waiting widget stop waiting."""
        await self.send_personal(websocket, {"type": "action_error", "content": f"⚠️ {text}"})

    async def broadcast(self, message: dict):
        """Send to the active session's connections."""
        client_id = S().client_id
        disconnected = []
        for conn_id, ws in list(self.active_connections.items()):
            if self.owner.get(conn_id) != client_id:
                continue
            try:
                await ws.send_json(message)
            except Exception:
                disconnected.append(conn_id)
        for conn_id in disconnected:
            self.disconnect(conn_id)


def session_state() -> dict | None:
    """What a reconnecting browser needs to show, or None for an untouched session."""
    s = S()
    anomaly_simulator.expire_containment()
    if not (has_case() or s.blocked_ips or s.is_attack_active):
        return None
    return {
        "type": "session_state",
        "blockedIps": sorted(s.blocked_ips),
        "isSimulating": s.is_attack_active,
        "workspace": s.current_workspace if has_case() else None,
    }


# ── Panels built from session data ───────────────────────────────

def _widget(component: str, widget_id: str, **props) -> dict:
    return {"component": component, "id": widget_id, "props": props}


async def _show_panel(manager, websocket, panel: dict, text: str):
    """Add a panel to the open case, or post it in the chat when no case is open."""
    if has_case():
        layout = S().current_workspace.setdefault("layout", [])
        layout[:] = [w for w in layout if w["id"] != panel["id"]] + [panel]
        await manager.send_personal(websocket, _agent(text))
        await manager.send_personal(websocket, {"type": "workspace_mount", "workspace": S().current_workspace})
    else:
        await manager.send_personal(websocket, _agent(text))
        await manager.send_personal(websocket, {"type": "widget", "action": "mount", **panel,
                                                "id": f"{panel['id']}-{uuid.uuid4().hex[:6]}"})


def _comparison_panel() -> dict:
    """Flagged source against everything else in the recent telemetry window."""
    s = S()
    events = [ev for _, ev in s.recent_events]
    flagged = [ev for ev in events if ev["src_ip"] == s.attacker_ip] if has_case() else [ev for ev in events if ev["is_threat"]]
    flagged_ids = {id(ev) for ev in flagged}
    others = [ev for ev in events if id(ev) not in flagged_ids]

    def average(evs):
        return f"{sum(e['bytes'] for e in evs) / len(evs):,.0f} B/event" if evs else "no events"

    who = s.attacker_ip if has_case() else "Flagged traffic"
    return _widget(
        "DynamicDashboard", "comparison-widget",
        title="Baseline Comparison",
        description=f"{who} against all other sources, last {len(events)} events",
        layoutType="cards",
        data=[
            {"label": "Baseline average", "value": average(others)},
            {"label": f"{who} average", "value": average(flagged)},
            {"label": "Baseline events", "value": f"{len(others):,}"},
            {"label": f"{who} events", "value": f"{len(flagged):,}"},
        ],
    )


STATUS_TEXT = {"active": "Active, not contained", "neutralized": "Contained", "false_positive": "Closed as a false positive"}


def _report_panel() -> dict:
    """Incident report from what this session actually detected and did."""
    s = S()
    actions = s.actions_taken or ["No containment action has been taken."]
    if has_case():
        title = f"INCIDENT REPORT: {s.case_id}"
        blocks = [
            {"type": "title", "content": title},
            {"type": "section", "content": "1. Overview"},
            {"type": "keyvalue", "content": {
                "Status": STATUS_TEXT.get(s.case_status, s.case_status), "Source": s.attacker_ip, "Target": s.victim_ip,
                "Detections this session": f"{s.detections_seen:,} of {s.events_seen:,} events"}},
            {"type": "paragraph", "content": s.hypothesis},
            {"type": "section", "content": "2. Evidence"},
            {"type": "list", "content": list(s.last_evidence)},
            {"type": "section", "content": "3. Actions taken"},
            {"type": "list", "content": list(actions)},
        ]
    else:
        title = "SESSION REPORT"
        blocks = [
            {"type": "title", "content": title},
            {"type": "paragraph", "content": "No investigation is open."},
            {"type": "keyvalue", "content": {"Events analyzed": f"{s.events_seen:,}",
                                             "Detections": f"{s.detections_seen:,}",
                                             "Contained sources": ", ".join(sorted(s.blocked_ips)) or "none"}},
            {"type": "section", "content": "Actions taken"},
            {"type": "list", "content": list(actions)},
        ]
    return _widget("DynamicDashboard", "report-widget", title="Executive Incident Report",
                   description=f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC from this session's data",
                   layoutType="document", blocks=blocks)


def _source_panel(ip: str) -> dict:
    events = [ev for _, ev in S().recent_events if ip in (ev["src_ip"], ev["dst_ip"])]
    rows = [{"ts": ev["ts"][11:19], "src": ev["src_ip"], "dst": f"{ev['dst_ip']}:{ev['port']}", "bytes": f"{ev['bytes']:,}",
             "verdict": f"{ev['attack_type']} ({ev['score']})" if ev["is_threat"] else "normal"}
            for ev in events[-15:]][::-1]
    return _widget("DynamicDashboard", f"source-{ip}", title=f"Activity for {ip}",
                   description=f"{len(events)} recent events, {sum(ev['is_threat'] for ev in events)} flagged",
                   layoutType="table",
                   columns=[{"key": "ts", "label": "Time (UTC)"}, {"key": "src", "label": "Source"},
                            {"key": "dst", "label": "Destination"}, {"key": "bytes", "label": "Bytes"},
                            {"key": "verdict", "label": "Verdict"}],
                   rows=rows)


# ── Chat commands that act on the workspace ──────────────────────
# These change case state, so they match a whole request, not a word inside one.

_QUESTION = re.compile(r"^\s*(is|was|are|were|do|does|did|how|what|why|when|which|who|could|should|would)\b|\?\s*$", re.I)
_ORDER = re.compile(r"\b(mark|close|dismiss|resolve|classify|treat|flag)\b", re.I)
_NEGATION = re.compile(r"\b(not|isn'?t|wasn'?t|never|no longer|don'?t|doubt)\b", re.I)
_FALSE_POSITIVE = re.compile(r"\bfalse[ -](positive|alarm)\b|\b(is|was|it'?s|that'?s|as) (a |an )?legitimate\b", re.I)
_REPORT = re.compile(r"^\s*(please\s+)?(an?\s+|the\s+)?(executive |incident |summary )*report\s*[.!]*\s*$"
                     r"|\b(generate|create|write|make|give|show|compile|draft|prepare|build|export)\b.*\breports?\b", re.I)
_COMPARE = re.compile(r"\b(compare|comparison)\b", re.I)
_HIDE_TOPOLOGY = re.compile(r"\bhide\b.*\b(graph|topology|network)\b", re.I)
_RESUME = re.compile(r"\b(continue|resume|reopen|restore)\b|\blast (investigation|case)\b|\byesterday'?s (investigation|case)\b", re.I)
_INVESTIGATE_IP = re.compile(r"^\s*investigate\s+([0-9a-fA-F:.]+)\s*$", re.I)


def is_false_positive_verdict(text: str) -> bool:
    """True only when the operator states or orders it. A question, a denial or the
    word "admin" must never close a live case."""
    if not _FALSE_POSITIVE.search(text) or _NEGATION.search(text):
        return False
    return bool(_ORDER.search(text)) or not _QUESTION.search(text)


async def _close_as_false_positive(manager, websocket, operator_text: str):
    s = S()
    if not has_case():
        await manager.send_personal(websocket, _agent("There is no open case to mark as a false positive."))
        return
    s.case_status = "false_positive"
    s.dismissed[s.attacker_ip] = time.time()
    s.proactive_triggered = False
    s.actions_taken.append(f"Closed as a false positive by the operator at {_clock()}.")
    ws = s.current_workspace
    original = [e for e in s.last_evidence if not e.startswith("Operator verdict")]
    s.last_evidence = [f"Operator verdict: \"{operator_text[:200]}\"", *original]
    ws.update(
        title=f"Closed as a false positive: {s.case_id}", threatType="False Positive", confidence=0.0,
        status="false_positive", evidence=s.last_evidence,
        hypothesis=f"The operator judged the activity from {s.attacker_ip} to be legitimate.",
        layout=[
            _widget("LiveTrafficChart", "traffic-ransomware", title="Live traffic", description="All sources"),
            _widget("DynamicDashboard", "case-verdict", title="Case verdict", description="Decided by the operator",
                    layoutType="cards", data=[
                        {"label": "Case", "value": s.case_id}, {"label": "Verdict", "value": "False positive"},
                        {"label": "Source", "value": s.attacker_ip},
                        {"label": "Alerts paused", "value": f"{anomaly_simulator.DISMISS_SECONDS // 60} min"}]),
        ],
    )
    still_blocked = s.attacker_ip in s.blocked_ips
    await save_case("resolved_false_positive", notes="Closed as a false positive by the operator.", resolved=True)
    await manager.send_personal(websocket, _agent(
        f"🕵️ **Case {s.case_id} closed as a false positive.**\n\n"
        f"This is your verdict; I did not verify it independently. Alerts from `{s.attacker_ip}` are paused for "
        f"{anomaly_simulator.DISMISS_SECONDS // 60} minutes, and every other source still alerts."
        + (f"\n\n`{s.attacker_ip}` is still contained. Unblock it from the topology map if it should have access." if still_blocked else "")))
    await manager.send_personal(websocket, {"type": "workspace_mount", "workspace": ws})
    await anomaly_simulator.open_next_pending_case(manager)


async def _handle_workspace_command(manager, websocket, text: str) -> bool:
    """Commands answered from session state. Returns False to let the planner answer."""
    if is_false_positive_verdict(text):
        await _close_as_false_positive(manager, websocket, text)
    elif _RESUME.search(text) and await restore_latest_investigation(manager, websocket):
        pass
    elif _COMPARE.search(text):
        await _show_panel(manager, websocket, _comparison_panel(), "📊 Compared the flagged source with the rest of the recent traffic.")
    elif _HIDE_TOPOLOGY.search(text) and has_case():
        ws = S().current_workspace
        ws["layout"] = [w for w in ws.get("layout", []) if w["component"] != "ThreatTopology"]
        await manager.send_personal(websocket, _agent("👁️ Hid the network topology."))
        await manager.send_personal(websocket, {"type": "workspace_mount", "workspace": ws})
    elif _REPORT.search(text) and not re.search(r"\?\s*$", text):
        await _show_panel(manager, websocket, _report_panel(), "📝 Report generated from this session's detections and actions.")
    elif (m := _INVESTIGATE_IP.match(text)) and (ips := parse_ips([m.group(1)])[0]):
        await _show_panel(manager, websocket, _source_panel(ips[0]), f"🔎 Recent activity for `{ips[0]}`.")
    else:
        return False
    return True


# ── Containment ──────────────────────────────────────────────────

STRATEGIES = {"block": "blocked", "rate-limit": "rate-limited to 10%", "quarantine": "quarantined"}
MAX_IPS_PER_ACTION = 50
MAX_CHAT_CHARS = 2000


def parse_ips(raw) -> tuple[list[str], list[str]]:
    """Split a client-supplied value into valid addresses and rejected entries."""
    valid, invalid = [], []
    for item in raw if isinstance(raw, list) else [raw]:
        try:
            if not isinstance(item, str):
                raise ValueError
            valid.append(str(ip_address(item.strip())))
        except ValueError:
            invalid.append(str(item)[:60])
    return list(dict.fromkeys(valid)), invalid


def _clock() -> str:
    return f"{datetime.now(timezone.utc):%H:%M:%S} UTC"


def _post_mitigation_workspace(ips: list[str], strategy: str, hours: int, scope: str) -> dict:
    s = S()
    return {
        "id": s.case_id,
        "title": f"Post-Mitigation Monitoring — {s.case_id}",
        "threatType": f"{s.current_workspace.get('threatType', 'Threat')} (Neutralized)",
        "status": "neutralized",
        "confidence": 0.0,
        "hypothesis": f"{s.attacker_ip} is {STRATEGIES[strategy]}. Watching for traffic to return to baseline.",
        "evidence": [*s.last_evidence, f"{', '.join(ips)} {STRATEGIES[strategy]} at {_clock()} for {hours}h ({scope} scope)."],
        "layout": [
            _widget("LiveTrafficChart", "post-mitigation-traffic", title="Post-Mitigation Traffic Monitor",
                    description="Traffic after containment", mitigatedIps=ips),
            _widget("DynamicDashboard", "blocked-threats-summary", title="Containment Summary",
                    description=f"Rules applied for case {s.case_id}", layoutType="cards", data=[
                        {"label": "Contained IPs", "value": str(len(ips))},
                        {"label": "Strategy", "value": strategy.upper()},
                        {"label": "Expires in", "value": f"{hours}h"},
                        {"label": "Scope", "value": "All traffic" if scope == "global" else "Internal hosts"}]),
            _widget("ThreatTopology", "topology-post-mitigation", title="Network Topology — Post-Mitigation",
                    nodes=[{"id": s.attacker_ip, "type": "attacker", "label": f"{s.attacker_ip} (contained)", "severity": "low"},
                           {"id": s.victim_ip, "type": "clean", "label": s.victim_ip, "severity": "low"}],
                    edges=[{"source": s.attacker_ip, "target": s.victim_ip, "attackType": "Contained", "bandwidth": 0}]),
        ],
    }


async def _contain(manager, websocket, session_id: str, payload: dict) -> bool:
    """Apply a containment rule and report what it actually achieved."""
    s = S()
    ips, invalid = parse_ips(payload.get("ips"))
    strategy = payload.get("strategy", "block")
    scope = payload.get("scope", "global")
    if invalid or not ips or len(ips) > MAX_IPS_PER_ACTION or strategy not in STRATEGIES or scope not in ("global", "local"):
        reason = (f"not valid IP addresses: {', '.join(invalid[:5])}" if invalid
                  else "no IP address was selected" if not ips
                  else f"at most {MAX_IPS_PER_ACTION} addresses at a time" if len(ips) > MAX_IPS_PER_ACTION
                  else "unknown strategy or scope")
        await manager.send_error(websocket, f"Nothing was contained: {reason}.")
        return False
    try:
        hours = min(72, max(1, int(payload.get("duration", 24))))
    except (TypeError, ValueError, OverflowError):
        hours = 24
    notes = str(payload.get("notes") or "")[:500]

    case_open = has_case() and s.case_status == "active"
    anomaly_simulator.block_ips(ips, strategy, hours, scope)
    contained_case = case_open and s.attacker_ip in s.blocked_ips
    if case_open and not contained_case:
        s.proactive_triggered = True  # the case is still open
    s.actions_taken.append(f"{', '.join(ips)} {STRATEGIES[strategy]} at {_clock()} for {hours}h ({scope} scope)."
                           + (f" Notes: {notes}" if notes else ""))
    await qdrant_memory.run_async(
        qdrant_memory.add_memory,
        text=f"Operator applied '{strategy}' to {', '.join(ips)} for {hours}h. Notes: {notes}",
        category="mitigation_actions", metadata={"session_id": session_id, "ips": ips, "strategy": strategy})

    await manager.broadcast({"type": "mitigation_applied", "blockedIps": ips, "strategy": strategy,
                             "timestamp": datetime.now(timezone.utc).isoformat()})
    if s.is_attack_active and s.sim_attacker in s.blocked_ips:
        s.is_attack_active = False
        await manager.broadcast({"type": "simulation_stopped"})

    summary = (f"✅ **Containment applied**\n\n**IPs:** {', '.join(ips)}\n**Result:** {STRATEGIES[strategy]} for {hours}h, "
               f"{'all traffic' if scope == 'global' else 'traffic to internal hosts only'}.\n\n")
    if contained_case:
        s.current_workspace = _post_mitigation_workspace(ips, strategy, hours, scope)
        s.case_status = "neutralized"
        s.last_evidence = s.current_workspace["evidence"]
        await save_case("neutralized", strategy=strategy, resolved=True,
                        notes=f"{', '.join(ips)} {STRATEGIES[strategy]}. {notes}".strip())
        await manager.send_personal(websocket, _agent(summary + f"Case **{s.case_id}** is marked as neutralized and saved."))
        await manager.broadcast({"type": "workspace_mount", "workspace": s.current_workspace})
        await anomaly_simulator.open_next_pending_case(manager)
    elif case_open:
        await manager.send_personal(websocket, _agent(
            summary + f"⚠️ Case **{s.case_id}** is still open: its attacker `{s.attacker_ip}` is not contained."))
    else:
        await manager.send_personal(websocket, _agent(summary.rstrip()))
    return True


async def _handle_action(manager, websocket, session_id: str, payload: dict):
    s = S()
    action = payload.get("action")

    if action == "isolate_ip":
        await _contain(manager, websocket, session_id, payload)

    elif action == "unblock_ip":
        ips, _ = parse_ips(payload.get("ips"))
        removed = anomaly_simulator.unblock_ips(ips)
        if not removed:
            await manager.send_error(websocket, "None of those addresses is contained.")
            return
        s.actions_taken.append(f"Containment removed from {', '.join(removed)} at {_clock()}.")
        await manager.broadcast({"type": "mitigation_removed", "ips": removed})
        await manager.send_personal(websocket, _agent(f"🔓 Containment removed from **{', '.join(removed)}**. Its traffic is analyzed again."))

    elif action == "simulate_attack":
        anomaly_simulator.set_attack_mode(True)
        await manager.send_personal(websocket, _agent(
            f"⚡ **Attack simulation started** from `{s.sim_attacker}`. A case opens after "
            f"{anomaly_simulator.ALERT_MIN_DETECTIONS} detections."))

    elif action == "stop_simulation":
        anomaly_simulator.set_attack_mode(False)
        await manager.send_personal(websocket, _agent("🛡️ **Attack simulation stopped.**"))

    elif action in ("incident_acknowledged", "incident_isolated"):
        inc_id = str(payload.get("incidentId", ""))
        incident = next((i for i in anomaly_simulator.build_incidents() if i["id"] == inc_id), None)
        if incident is None:
            await manager.send_error(websocket, "That incident is no longer active.")
        elif action == "incident_isolated":
            await _contain(manager, websocket, session_id, {"ips": [incident["sourceIp"]], "notes": f"From triage {inc_id}"})
        else:
            s.acknowledged.add(inc_id)
            await qdrant_memory.run_async(
                qdrant_memory.add_memory, text=f"Operator acknowledged incident {inc_id}.", category="incident_actions",
                metadata={"session_id": session_id, "incident_id": inc_id, "action": "acknowledge"})
            await manager.send_personal(websocket, _agent(f"Incident `{inc_id}` acknowledged. The source is not contained."))

    elif action == "dismiss_widget":
        widget_id = payload.get("id", "")
        layout = s.current_workspace.get("layout", [])
        layout[:] = [w for w in layout if w["id"] != widget_id]
        await manager.send_personal(websocket, {"type": "widget", "action": "unmount", "id": widget_id})

    elif action == "dismiss_case":
        # Takes the case off screen. The saved copy and any containment rules stay.
        if has_case():
            s.dismissed[s.attacker_ip] = time.time()
            s.proactive_triggered = False
            reset_current_workspace()
        await manager.broadcast({"type": "workspace_unmount"})
        await anomaly_simulator.open_next_pending_case(manager)

    elif action == "dynamic_form_submit":
        values = payload.get("formData")
        values = values if isinstance(values, dict) else {}
        text = ", ".join(f"{str(k)[:60]}={str(v)[:120]}" for k, v in list(values.items())[:20]) or "no values"
        await qdrant_memory.run_async(qdrant_memory.add_memory, text=f"Operator submitted a form: {text}",
                                      category="form_submissions", metadata={"session_id": session_id})
        await manager.send_personal(websocket, _agent(f"Saved to this session's memory: {text}. Nothing was changed on any device."))

    elif action == "clear_memory":
        await qdrant_memory.run_async(qdrant_memory.clear_memories)
        anomaly_simulator.unblock_all()
        anomaly_simulator.set_attack_mode(False)
        for store in (s.pending_cases, s.dismissed, s.acknowledged, s.actions_taken, s.detections_by_src, s.recent_events):
            store.clear()
        reset_current_workspace()
        await manager.broadcast({"type": "session_cleared"})
        await manager.send_personal(websocket, _agent("🧹 Saved cases, containment rules and the workspace were deleted."))

    else:
        await manager.send_error(websocket, f"`{str(action)[:60]}` isn't connected to anything in this demo, so nothing was changed.")


async def handle_ws_message(manager: ConnectionManager, websocket: WebSocket, session_id: str, data):
    """
    Route incoming WebSocket messages by type.

      - {"type": "chat", "content": "..."}     → workspace command, else the planner
      - {"type": "action", "payload": {...}}   → operator actions from the widgets
    """
    if not isinstance(data, dict):
        await manager.send_error(websocket, "Messages must be JSON objects.")
        return
    msg_type = data.get("type", "")

    if msg_type == "action":
        payload = data.get("payload")
        if not isinstance(payload, dict):
            await manager.send_error(websocket, "That action was malformed.")
        elif not session.allow_action(S()):
            await manager.send_error(websocket, "Too many actions in a minute. Try again shortly.")
        else:
            await _handle_action(manager, websocket, session_id, payload)
        return

    if msg_type != "chat":
        await manager.send_error(websocket, f"Unknown message type: `{str(msg_type)[:60]}`")
        return

    content = data.get("content")
    if not isinstance(content, str):
        await manager.send_error(websocket, "Chat messages must be text.")
        return
    user_text = content.strip()
    if not user_text:
        return
    if len(user_text) > MAX_CHAT_CHARS:
        await manager.send_error(websocket, f"That message is too long (limit {MAX_CHAT_CHARS:,} characters).")
        return

    # Before anything reads or writes memory, changes a case or calls the LLM.
    if not session.allow_chat(S()):
        await manager.send_personal(websocket, _agent(
            f"⏳ You're sending messages quickly. To keep the shared demo responsive, "
            f"each visitor gets {session.CHATS_PER_MINUTE} messages a minute. Try again shortly."))
        return

    if await _handle_workspace_command(manager, websocket, user_text):
        return

    await qdrant_memory.run_async(
        qdrant_memory.add_memory, text=f"User asked: {user_text}", category="chat_history",
        metadata={"session_id": session_id, "speaker": "user"})

    responses = await plan_investigation(user_text)
    for response in responses:
        await manager.send_personal(websocket, response)
    await manager.send_personal(websocket, {"type": "agent_mode", **(S().agent_mode or llm_orchestrator.LAST_MODE)})

    for response in responses:
        if response["type"] == "chat":
            text, category, extra = f"Agent answered: {response['content']}", "chat_history", {"speaker": "agent"}
        else:
            text = f"Agent mounted widget: {response['component']} (ID: {response['id']})"
            category, extra = "widget_actions", {"component": response["component"]}
        await qdrant_memory.run_async(qdrant_memory.add_memory, text=text, category=category,
                                      metadata={"session_id": session_id, **extra})
