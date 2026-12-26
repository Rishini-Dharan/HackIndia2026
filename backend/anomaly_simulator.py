"""
Q-Guardian OS — Anomaly Simulator Background Task

Generates simulated network telemetry events and broadcasts them
to all connected WebSocket clients every 500ms.

Features:
  - Realistic baseline traffic with weighted protocol distributions
  - Per-visitor containment rules (block, rate-limit, quarantine) with scope and expiry
  - Proactive workspace mounting on critical threat detection
"""

import asyncio
import csv
import gzip
import os
import random
import time
from collections import Counter, deque
from pathlib import Path
from typing import TypedDict
from ipaddress import ip_address, ip_network
from datetime import datetime, timezone
from connections import ConnectionManager, agent_message
from log_privacy import error_name
from models import BlockedEvent, ClassifiedEvent, ContainmentRule, RawEvent, Scope, Strategy
from session import current_session
from settings import settings
from workspace import end_containment, reset_current_workspace, show_case, start_saving_case, warn_if_unsaved


# ── Realistic Traffic Configuration ──────────────────────────────

# Protocol distributions mirroring real enterprise network patterns
class ProtocolProfile(TypedDict):
    weight: int
    ports: list[int]
    byte_range: tuple[int, int]
    threat_capable: bool


PROTOCOL_PROFILES: dict[str, ProtocolProfile] = {
    "HTTPS": {"weight": 35, "ports": [443, 8443],       "byte_range": (200, 1500),  "threat_capable": False},
    "HTTP":  {"weight": 20, "ports": [80, 8080, 8000],  "byte_range": (500, 4000),  "threat_capable": True},
    "DNS":   {"weight": 20, "ports": [53],               "byte_range": (64, 512),    "threat_capable": True},
    "TCP":   {"weight": 10, "ports": [3306, 5432, 6379], "byte_range": (100, 2000),  "threat_capable": True},
    "SSH":   {"weight": 5,  "ports": [22],               "byte_range": (64, 256),    "threat_capable": True},
    "ICMP":  {"weight": 5,  "ports": [0],                "byte_range": (64, 128),    "threat_capable": False},
    "UDP":   {"weight": 5,  "ports": [123, 514, 1194],   "byte_range": (64, 1000),   "threat_capable": False},
}

# Weighted protocol selection list
_PROTO_NAMES = []
_PROTO_WEIGHTS = []
for name, profile in PROTOCOL_PROFILES.items():
    _PROTO_NAMES.append(name)
    _PROTO_WEIGHTS.append(profile["weight"])

# Realistic internal subnet pools (weighted towards common workstation ranges)
INTERNAL_SUBNETS = [
    ("192.168.1", 40),   # Main office LAN
    ("192.168.2", 15),   # Guest network
    ("10.0.1", 20),      # Server VLAN
    ("10.0.2", 10),      # Dev VLAN
    ("172.16.0", 10),    # Management
    ("172.16.5", 5),     # DMZ
]

EXTERNAL_SUBNETS = [
    ("104.26.10", 15),   # CDN / Cloudflare
    ("142.250.80", 15),  # Google
    ("13.107.42", 10),   # Microsoft
    ("151.101.1", 10),   # Reddit/Fastly
    ("203.0.113", 5),    # Documentation range
    ("45.33.32", 5),     # Threat range
]

_INT_NETS = [s[0] for s in INTERNAL_SUBNETS]
_INT_WEIGHTS = [s[1] for s in INTERNAL_SUBNETS]
_EXT_NETS = [s[0] for s in EXTERNAL_SUBNETS]
_EXT_WEIGHTS = [s[1] for s in EXTERNAL_SUBNETS]

ATTACK_TYPES = ["DDoS", "SQLi", "XSS", "BruteForce", "PortScan", "C2-Beacon", "DataExfil"]
SEVERITIES = ["low", "medium", "high", "critical"]
SEVERITY_WEIGHTS = [0.45, 0.30, 0.18, 0.07]



def _random_internal_ip() -> str:
    subnet = random.choices(_INT_NETS, weights=_INT_WEIGHTS, k=1)[0]
    return f"{subnet}.{random.randint(1, 254)}"


def _random_external_ip() -> str:
    subnet = random.choices(_EXT_NETS, weights=_EXT_WEIGHTS, k=1)[0]
    return f"{subnet}.{random.randint(1, 254)}"


# ── UNSW-NB15 replay ─────────────────────────────────────────────
# The demo replays flows sampled from UNSW-NB15's held-out *testing* set
# (ml/unsw_replay.csv.gz, built by ml/train_unsw_live.py), so the live detector
# scores real traffic it never trained on. Each flow keeps its sensor-computed
# features; only IP addresses are assigned here, since the public CSV omits them.
REPLAY_PATH = Path(__file__).resolve().parent / "ml" / "unsw_replay.csv.gz"
SERVICE_PORTS = {"http": 80, "ssl": 443, "dns": 53, "ssh": 22, "smtp": 25, "ftp": 21,
                 "ftp-data": 20, "pop3": 110, "snmp": 161, "dhcp": 67, "irc": 6667, "radius": 1812}
_REPLAY: dict | None = None


def _replay_pools() -> dict | None:
    global _REPLAY
    if _REPLAY is None:
        if not REPLAY_PATH.exists() or os.getenv("QG_SIMULATOR") == "synthetic":
            _REPLAY = {}
        else:
            with gzip.open(REPLAY_PATH, "rt", newline="") as fh:
                rows = list(csv.DictReader(fh))
            _REPLAY = {"normal": [r for r in rows if r["attack_cat"] == "Normal"],
                       "attack": [r for r in rows if r["attack_cat"] != "Normal"]}
            _REPLAY["families"] = {}
            for r in _REPLAY["attack"]:
                _REPLAY["families"].setdefault(r["attack_cat"], []).append(r)
    return _REPLAY or None


def _event_from_flow(row: dict, src_ip: str, dst_ip: str) -> RawEvent:
    proto = row["proto"].upper()
    port = SERVICE_PORTS.get(row["service"], random.randint(1024, 65535) if proto in ("TCP", "UDP") else 0)
    flow = {k: row[k] for k in ("proto", "service", "sbytes", "ct_src_ltm", "ct_src_dport_ltm")}
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": proto,
        "port": port,
        "bytes": int(float(row["sbytes"])),
        "flow": flow,
        "dataset_label": row["attack_cat"],  # ground truth, kept out of the detector's input
    }


def _generate_baseline_event() -> RawEvent:
    pools = _replay_pools()
    if pools:
        dst = _random_external_ip() if random.random() < 0.7 else _random_internal_ip()
        return _event_from_flow(random.choice(pools["normal"]), _random_internal_ip(), dst)
    return _generate_synthetic_baseline_event()


class SyntheticEvent(RawEvent):
    """Carries the generator's own labels. The detector ignores them and scores the event itself."""
    severity: str
    is_threat: bool
    attack_type: str | None
    score: float


def _generate_synthetic_baseline_event() -> SyntheticEvent:
    """Generate a single synthetic baseline telemetry event (used when no replay file)."""
    proto_name = random.choices(_PROTO_NAMES, weights=_PROTO_WEIGHTS, k=1)[0]
    profile = PROTOCOL_PROFILES[proto_name]

    # Determine direction: 70% outbound (internal→external), 30% internal-only
    if random.random() < 0.7:
        src_ip = _random_internal_ip()
        dst_ip = _random_external_ip()
    else:
        src_ip = _random_internal_ip()
        dst_ip = _random_internal_ip()

    byte_lo, byte_hi = profile["byte_range"]
    base_bytes = random.randint(byte_lo, byte_hi)

    # Occasional micro-bursts (10% chance of 2-5x traffic spike)
    if random.random() < 0.10:
        base_bytes = int(base_bytes * random.uniform(2.0, 5.0))

    # Small chance of low-severity anomaly in baseline (makes data realistic)
    severity = random.choices(SEVERITIES, weights=[0.70, 0.25, 0.04, 0.01], k=1)[0]
    is_threat = severity in ("high", "critical") and profile["threat_capable"] and random.random() < 0.15

    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": proto_name,
        "port": random.choice(profile["ports"]),
        "bytes": base_bytes,
        "severity": severity,
        "is_threat": is_threat,
        "attack_type": random.choice(ATTACK_TYPES) if is_threat else None,
        "score": round(random.uniform(0.6, 0.85), 3) if is_threat else round(random.uniform(0.0, 0.2), 3),
    }


SIM_ATTACKERS = ["45.33.12.99"] + [f"45.33.12.{n}" for n in range(100, 140)]


def _generate_attack_event() -> RawEvent:
    """One attack event from the current simulated attacker. Containment is applied in
    process_event, the same way as for any other source."""
    src_ip = current_session().sim_attacker
    pools = _replay_pools()
    if pools:
        # One attack family per simulated attack, so the case tells a coherent story.
        family = current_session().attack_family or random.choice(sorted(pools["families"]))
        current_session().attack_family = family
        return _event_from_flow(random.choice(pools["families"][family]), src_ip, "192.168.1.10")

    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "src_ip": src_ip,
        "dst_ip": "192.168.1.10",
        "protocol": "TCP",
        "port": 445,
        "bytes": random.randint(30000, 65535),
    }


def set_attack_mode(active: bool) -> None:
    visitor = current_session()
    visitor.is_attack_active = active
    visitor.attack_family = None  # a new simulated attack picks a new family
    if active:
        # A source that is contained, dismissed or already has the open case would raise no
        # new alert, so the next simulated attack comes from a different address.
        expire_containment()
        busy = visitor.blocked_ips | set(visitor.dismissed) | ({visitor.attacker_ip} if visitor.case_status == "active" else set())
        visitor.sim_attacker = next((ip for ip in SIM_ATTACKERS if ip not in busy), SIM_ATTACKERS[0])
    print(f"[SIMULATOR] Attack mode updated: {active}")


# ── Containment ──────────────────────────────────────────────────

RATE_LIMIT_PASS = settings.rate_limit_pass


def block_ips(ips: list[str], strategy: Strategy = "block", hours: float = 24, scope: Scope = "global") -> None:
    """Contain sources until the rule expires."""
    visitor = current_session()
    now = time.time()
    for ip in ips:
        visitor.blocked_ips.add(ip)
        visitor.containment[ip] = ContainmentRule(strategy=strategy, scope=scope, hours=hours, expires=now + hours * 3600)
        visitor.pending_cases.pop(ip, None)
    print(f"[SIMULATOR] {strategy} {ips} (total contained: {len(visitor.blocked_ips)})")


def unblock_ips(ips: list[str]) -> list[str]:
    """Remove containment rules; returns the addresses that had one."""
    visitor = current_session()
    removed = [ip for ip in ips if ip in visitor.blocked_ips]
    for ip in removed:
        visitor.blocked_ips.discard(ip)
        visitor.containment.pop(ip, None)
        visitor.detections_by_src.pop(ip, None)  # needs fresh detections before it alerts again
    if removed:
        kept = [(t, event) for t, event in visitor.recent_detections if event["src_ip"] not in removed]
        visitor.recent_detections.clear()
        visitor.recent_detections.extend(kept)
    return removed


def _judged_legitimate(src: str) -> bool:
    """Closed as a false positive, and its alerts are still paused. A case that was only
    dismissed doesn't count: its source stays on the map and in triage."""
    visitor = current_session()
    return src in visitor.false_positives and time.time() - visitor.dismissed.get(src, 0) < DISMISS_SECONDS


def unblock_all() -> None:
    """Clear every containment rule (used on reset/clear)."""
    visitor = current_session()
    visitor.blocked_ips.clear()
    visitor.containment.clear()


def expire_containment() -> None:
    """Drop rules that ran out. announce_expired_rules() tells the visitor."""
    visitor = current_session()
    now = time.time()
    visitor.expired_rules += unblock_ips([ip for ip, rule in visitor.containment.items() if now >= rule.expires])


async def announce_expired_rules(manager: ConnectionManager) -> None:
    visitor = current_session()
    expired, visitor.expired_rules = visitor.expired_rules, []
    expired = [ip for ip in expired if ip not in visitor.blocked_ips]  # contained again since
    if expired:
        case_changed = end_containment()
        await manager.broadcast({"type": "mitigation_removed", "ips": expired})
        await manager.broadcast(agent_message(
            f"⏱️ The containment rule for **{', '.join(expired)}** expired. Its traffic is analyzed again."))
        if case_changed:
            await show_case(manager)


def _is_contained(event: RawEvent) -> bool:
    """Whether a containment rule drops this event. Rules act on what a source sends; a
    quarantine also drops what is sent to the address."""
    visitor = current_session()
    target_rule = visitor.containment.get(event["dst_ip"])
    if target_rule and target_rule.strategy == "quarantine" and (target_rule.scope == "global" or _is_private(event["dst_ip"])):
        return True
    if event["src_ip"] not in visitor.blocked_ips:
        return False
    rule = visitor.containment.get(event["src_ip"])
    if rule is None:
        return True
    if rule.scope == "local" and not _is_private(event["dst_ip"]):
        return False  # "local" protects internal hosts only
    if rule.strategy == "rate-limit":
        return random.random() >= RATE_LIMIT_PASS
    return True


# Recent detections are the only source for attackers, incidents and containment targets.
TOPOLOGY_WINDOW_SECONDS = settings.topology_window_seconds
MAX_NODES_PER_GROUP = 6


# RFC 1918 LAN ranges only. ipaddress.is_private also counts documentation and
# reserved ranges (e.g. 203.0.113.0/24), which are not internal hosts.
_INTERNAL_NETS = [ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _is_private(ip: str) -> bool:
    try:
        addr = ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETS)


def active_attackers(window_s: float = TOPOLOGY_WINDOW_SECONDS) -> list[str]:
    """Sources of unblocked detections in the window, most recent first."""
    expire_containment()
    cutoff = time.time() - window_s
    seen: dict[str, None] = {}
    counts: Counter = Counter()
    for t, event in reversed(current_session().recent_detections):
        if t < cutoff:
            break
        if event["src_ip"] not in current_session().blocked_ips:
            counts[event["src_ip"]] += 1
            seen.setdefault(event["src_ip"], None)
    return [ip for ip in seen if counts[ip] >= ALERT_MIN_DETECTIONS and not _judged_legitimate(ip)]


def build_topology(window_s: float = TOPOLOGY_WINDOW_SECONDS) -> dict:
    """Nodes and edges from real recent detections. With no detections, only
    recently seen internal hosts are returned, marked clean."""
    expire_containment()
    cutoff = time.time() - window_s
    recent = [event for t, event in current_session().recent_events if t >= cutoff]
    # Same rule as opening a case: a source counts as an attacker only after
    # ALERT_MIN_DETECTIONS detections in the window, so a lone false positive on
    # normal traffic never appears as an attacker on the map.
    detected = [event for t, event in current_session().recent_detections if t >= cutoff]
    detections = Counter(event["src_ip"] for event in detected)
    threats = [event for event in detected if event["src_ip"] not in current_session().blocked_ips
               and detections[event["src_ip"]] >= ALERT_MIN_DETECTIONS and not _judged_legitimate(event["src_ip"])]

    pairs: dict[tuple, dict] = {}
    for event in threats:
        key = (event["src_ip"], event["dst_ip"])
        agg = pairs.setdefault(key, {"bytes": 0, "types": Counter(), "score": 0.0})
        agg["bytes"] += event["bytes"]
        agg["types"][event["attack_type"]] += 1
        agg["score"] = max(agg["score"], event["score"])

    attackers = list(dict.fromkeys(src for src, _ in pairs))[:MAX_NODES_PER_GROUP]
    victims = list(dict.fromkeys(dst for src, dst in pairs if src in attackers))[:MAX_NODES_PER_GROUP]
    involved = set(attackers) | set(victims)
    clean = list(dict.fromkeys(
        ip for event in reversed(recent) for ip in (event["src_ip"], event["dst_ip"])
        if ip not in involved and _is_private(ip)
    ))[:MAX_NODES_PER_GROUP]

    nodes = (
        [{"id": ip, "type": "attacker", "label": ip, "severity": "critical"} for ip in attackers]
        + [{"id": ip, "type": "victim", "label": ip, "severity": "high"} for ip in victims]
        + [{"id": ip, "type": "clean", "label": ip, "severity": "low"} for ip in clean]
    )
    edges = [
        {"source": src, "target": dst, "attackType": agg["types"].most_common(1)[0][0],
         "bandwidth": agg["bytes"]}
        for (src, dst), agg in pairs.items() if src in attackers and dst in victims
    ]
    minutes = int(window_s // 60)
    summary = (
        f"{len(attackers)} active attacker(s) and {len(victims)} targeted host(s) from detections in the last {minutes} min."
        if attackers else f"No active threats detected in the last {minutes} min; showing recently seen internal hosts."
    )
    return {"nodes": nodes, "edges": edges, "summary": summary}


# Open a case only after repeated detections from one source, as SOC tooling does,
# so an isolated false positive (~1.4% of replayed normal flows) never pages anyone.
ALERT_MIN_DETECTIONS = settings.alert_min_detections
ALERT_WINDOW_SECONDS = settings.alert_window_seconds

LAST_INGEST_AT: float = 0.0  # time of the last batch received from the Java ingester
INGEST_TAKEOVER_SECONDS = settings.ingest_takeover_seconds

DISMISS_SECONDS = settings.dismiss_seconds
PENDING_CASE_SECONDS = settings.pending_case_seconds
MAX_PENDING_CASES = settings.max_pending_cases
MAX_TRACKED_SOURCES = 5000


def build_incidents() -> list[dict]:
    """Triage entries from real detections: one per source that passed the alert rule."""
    expire_containment()
    visitor = current_session()
    cutoff = time.time() - TOPOLOGY_WINDOW_SECONDS
    by_src: dict[str, list[ClassifiedEvent]] = {}
    for t, event in visitor.recent_detections:
        if t >= cutoff:
            by_src.setdefault(event["src_ip"], []).append(event)
    incidents = []
    for src, detections in by_src.items():
        if len(detections) < ALERT_MIN_DETECTIONS or _judged_legitimate(src):
            continue
        inc_id = f"INC-{src}"
        kind = Counter(e["attack_type"] for e in detections).most_common(1)[0][0]
        incidents.append({
            "id": inc_id, "title": f"{kind} ({len(detections)} detections)", "severity": "critical",
            "sourceIp": src, "targetIp": detections[-1]["dst_ip"], "timestamp": detections[-1]["ts"],
            "status": "isolated" if src in visitor.blocked_ips else "acknowledged" if inc_id in visitor.acknowledged else "new",
        })
    return incidents[::-1]


def _record_detection(src: str, now: float) -> int:
    """Detections from this source inside the alert window, including this one."""
    by_src = current_session().detections_by_src
    if len(by_src) > MAX_TRACKED_SOURCES:
        for ip in [ip for ip, times in by_src.items() if now - times[-1] > ALERT_WINDOW_SECONDS]:
            del by_src[ip]
    recent = by_src.setdefault(src, deque())
    recent.append(now)
    while now - recent[0] > ALERT_WINDOW_SECONDS:
        recent.popleft()
    return len(recent)


async def open_case(manager: ConnectionManager, event: ClassifiedEvent) -> None:
    """Open an investigation for this detection and show it to the visitor."""
    visitor = current_session()
    reset_current_workspace(event)
    visitor.pending_cases.pop(event["src_ip"], None)
    visitor.false_positives.discard(event["src_ip"])
    case_id = visitor.case_id
    saving = start_saving_case("active", notes="Opened automatically on a critical detection.")
    print(f"[DETECT] {event['attack_type']} from {event['src_ip']} score={event['score']} via {event['detector']}")
    # The alert never waits for memory: a slow or failed save is reported afterwards.
    await manager.broadcast(agent_message(
        f"⚠️ **CRITICAL THREAT DETECTED: {event['attack_type']}**\n\n"
        f"Source `{event['src_ip']}` → `{event['dst_ip']}:{event['port']}`, "
        f"score **{event['score']}** (`{event['detector']}`). I have opened investigation "
        f"workspace **{case_id}** with topology, traffic and containment panels."))
    await show_case(manager)
    warn_if_unsaved(manager, saving, case_id)


async def open_next_pending_case(manager: ConnectionManager) -> bool:
    """After a case closes, open one for an attacker that appeared in the meantime."""
    visitor = current_session()
    now = time.time()
    # Another attacker may have opened a case while the last one was being saved.
    while visitor.pending_cases and visitor.case_status != "active":
        src = next(iter(visitor.pending_cases))
        seen_at, event = visitor.pending_cases.pop(src)
        if src not in visitor.blocked_ips and src not in visitor.dismissed and now - seen_at < PENDING_CASE_SECONDS:
            await open_case(manager, event)
            return True
    return False


async def process_event(manager: ConnectionManager, raw_event: RawEvent) -> ClassifiedEvent | BlockedEvent:
    """Classify one telemetry event, broadcast it, and open an investigation once a
    source passes the alert rule. Used by both the built-in simulator and the
    POST /ingest endpoint fed by the Java ingestion service."""
    visitor = current_session()
    src = raw_event["src_ip"]
    now = time.time()
    visitor.events_seen += 1
    if src in visitor.blocked_ips or raw_event["dst_ip"] in visitor.blocked_ips:
        expire_containment()
        await announce_expired_rules(manager)
        if _is_contained(raw_event):
            return {**raw_event, "blocked": True}
    event = visitor.detector.classify(raw_event)
    visitor.recent_events.append((now, event))
    await manager.broadcast({"type": "telemetry", "data": event})
    if not event["is_threat"]:
        return event

    visitor.detections_seen += 1
    visitor.recent_detections.append((now, event))
    detections = _record_detection(src, now)
    if src in visitor.dismissed and now - visitor.dismissed[src] >= DISMISS_SECONDS:
        del visitor.dismissed[src]
    # Traffic a rule lets through (rate limit, local scope) is already being handled.
    if detections < ALERT_MIN_DETECTIONS or src in visitor.blocked_ips or src in visitor.dismissed:
        return event

    if visitor.case_status != "active":
        await open_case(manager, event)
    elif src != visitor.attacker_ip and src not in visitor.pending_cases and len(visitor.pending_cases) < MAX_PENDING_CASES:
        # Another case is on screen: say so now, open this one when that case closes.
        visitor.pending_cases[src] = (now, event)
        await manager.broadcast(agent_message(
            f"⚠️ **Second attacker: {event['attack_type']}** from `{src}` → `{event['dst_ip']}:{event['port']}` "
            f"(score **{event['score']}**). Its case opens when you close **{visitor.case_id}**, "
            f"or say *block {src}* to contain it now."))
    return event


async def _simulate_tick(manager: ConnectionManager) -> None:
    """One 500 ms tick of simulated traffic for the active session."""
    if current_session().is_attack_active:
        await process_event(manager, _generate_attack_event())
        for _ in range(random.randint(1, 2)):
            await process_event(manager, _generate_baseline_event())
    else:
        for _ in range(random.randint(2, 4)):
            await process_event(manager, _generate_baseline_event())


async def _tick_for(manager: ConnectionManager, client_id: str, simulate: bool) -> None:
    import session
    with session.use_session(session.get_or_create(client_id)):
        expire_containment()
        await announce_expired_rules(manager)
        if simulate:
            await _simulate_tick(manager)


async def anomaly_simulator(manager: ConnectionManager) -> None:
    """Background task: every 500 ms, generate telemetry for each connected
    visitor's own session, unless the Java ingester is feeding real traffic."""
    import session
    print("[SIMULATOR] Anomaly simulator started (500ms interval, per session)")
    ticks: dict[str, asyncio.Task[None]] = {}
    while True:
        try:
            simulate = time.time() - LAST_INGEST_AT >= INGEST_TAKEOVER_SECONDS
            for cid, tick in list(ticks.items()):
                if tick.done():
                    del ticks[cid]
                    if not tick.cancelled() and (error := tick.exception()):
                        print(f"[SIMULATOR] Tick failed: {error_name(error)}")
            # One task per visitor, never waited for: a slow socket delays only its own visitor,
            # who gets no new tick until the last one is through.
            for cid in manager.connected_client_ids() - ticks.keys():
                ticks[cid] = asyncio.create_task(_tick_for(manager, cid, simulate))
            session.evict_idle(manager.connected_client_ids())
            await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            for tick in ticks.values():
                tick.cancel()
            print("[SIMULATOR] Anomaly simulator stopped.")
            raise
        except Exception as e:
            print(f"[SIMULATOR] Error: {error_name(e)}")
            await asyncio.sleep(1)
