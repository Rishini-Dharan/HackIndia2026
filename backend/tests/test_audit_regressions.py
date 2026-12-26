"""Regression tests for the flaws found in the December 2026 audit."""

import asyncio
import json
import time

import pytest
from fastapi.testclient import TestClient

import anomaly_simulator as sim
import planner_tools
import llm_orchestrator as llm
import main
import qdrant_memory
import session
import workspace
import ws_handler
from ml_detector import MLAnomalyDetector
from widget_props import clean_props


class FakeSocket:
    def __init__(self):
        self.sent = []

    async def send_json(self, message):
        self.sent.append(json.loads(json.dumps(message)))


class Visitor:
    """One connected visitor without a server."""
    count = 0

    def __init__(self):
        Visitor.count += 1
        self.session = session.get_or_create(f"audit-visitor-{Visitor.count:04d}")
        self.manager, self.socket = ws_handler.ConnectionManager(), FakeSocket()
        self.manager.active_connections["c"] = self.socket
        self.manager.owner["c"] = self.session.client_id

    def _run(self, coro_fn):
        self.socket.sent.clear()
        with session.use_session(self.session):
            asyncio.run(coro_fn())
        return list(self.socket.sent)

    def send(self, data):
        return self._run(lambda: ws_handler.handle_ws_message(self.manager, self.socket, "c", data))

    def chat(self, text):
        return self.send({"type": "chat", "content": text})

    def act(self, action, **payload):
        return self.send({"type": "action", "payload": {"action": action, **payload}})

    def smb(self, src, dst="192.168.1.10", n=3):
        async def go():
            for _ in range(n):
                await sim.process_event(self.manager, {"src_ip": src, "dst_ip": dst, "protocol": "TCP",
                                                       "port": 445, "bytes": 60000, "ts": None})
        return self._run(go)

    def ticks(self, n):
        async def go():
            for _ in range(n):
                await sim._simulate_tick(self.manager)
        return self._run(go)


def cases(messages):
    return [m["workspace"] for m in messages if m["type"] == "workspace_mount"]


def errors(messages):
    return [m for m in messages if m["type"] == "action_error"]


# ── Wrong containment target ─────────────────────────────────────

def test_address_that_contains_a_template_address_is_not_rewritten():
    v = Visitor()
    event = {"src_ip": "192.168.1.100", "dst_ip": "10.0.1.5", "port": 445, "protocol": "TCP", "bytes": 1,
             "attack_type": "DDoS", "score": 0.99, "detector": "d", "severity": "critical", "ts": "now"}
    with session.use_session(v.session):
        ws_handler.reset_current_workspace(event)
    panel = next(w for w in v.session.current_workspace["layout"] if w["component"] == "MitigationAction")
    assert panel["props"]["threatIps"] == ["192.168.1.100"]
    assert "10.0.1.50" not in str(v.session.current_workspace)


def test_real_data_is_never_retargeted():
    v = Visitor()
    v.smb("8.8.4.4", "10.0.1.5")
    v._run(lambda: v.manager.send_personal(v.socket, {"type": "chat", "content": "192.168.1.10 is healthy"}))
    assert v.socket.sent[0]["content"] == "192.168.1.10 is healthy"


# ── Missed attackers ─────────────────────────────────────────────

def test_second_attacker_is_announced_then_gets_its_own_case():
    v = Visitor()
    first = cases(v.smb("8.8.4.4"))[0]
    during = v.smb("1.1.1.1", "192.168.1.20", n=10)
    assert not cases(during), "must not replace the case on screen"
    assert sum("1.1.1.1" in m.get("content", "") for m in during if m["type"] == "chat") == 1
    after = cases(v.act("isolate_ip", ips=["8.8.4.4"], strategy="block"))
    assert after[0]["status"] == "neutralized" and after[0]["id"] == first["id"]
    assert after[1]["status"] == "active" and "1.1.1.1" in after[1]["hypothesis"]
    assert after[1]["id"] != first["id"], "two cases in one second need different ids"


def test_false_positive_silences_only_that_source():
    v = Visitor()
    v.smb("8.8.4.4")
    v.chat("this is a false positive backup admin session")
    assert not cases(v.smb("8.8.4.4", n=5))
    assert len(cases(v.smb("1.1.1.1"))) == 1


# ── Closing a case by accident ───────────────────────────────────

@pytest.mark.parametrize("text", [
    "Was the administrator account compromised by this attack?", "admin", "is this a false positive?",
    "this is not a false positive", "I doubt this is a false positive", "does legitimate traffic look like this?",
])
def test_these_never_close_a_case(text):
    v = Visitor()
    v.smb("8.8.4.4")
    v.chat(text)
    assert v.session.case_status == "active"


@pytest.mark.parametrize("text", ["this is a false positive backup admin session", "mark this case as a false positive",
                                  "can you close this as a false alarm?", "that was legitimate"])
def test_these_close_it_without_inventing_evidence(text):
    v = Visitor()
    v.smb("8.8.4.4")
    ws = cases(v.chat(text))[0]
    assert ws["status"] == "false_positive"
    assert "domain_admin_alex" not in str(ws) and any(text in e for e in ws["evidence"])


def test_closed_case_is_restored_as_closed():
    v = Visitor()
    v.smb("8.8.4.4", "10.0.1.5")
    v.chat("mark this as a false positive")
    with session.use_session(v.session):
        ws_handler.reset_current_workspace()
    ws = cases(v.chat("continue"))[0]
    assert ws["status"] == "false_positive" and ws["confidence"] == 0.0
    assert (v.session.attacker_ip, v.session.victim_ip) == ("8.8.4.4", "10.0.1.5")


# ── Reports and panels state facts ───────────────────────────────

def test_report_matches_what_was_done():
    v = Visitor()
    v.smb("8.8.4.4")
    before = str(cases(v.chat("generate executive report"))[0]["layout"][-1])
    assert "No containment action has been taken" in before and "8.8.4.4" in before
    v.act("isolate_ip", ips=["8.8.4.4"], strategy="block")
    after = str(cases(v.chat("report"))[0]["layout"][-1])
    assert "8.8.4.4 blocked" in after and "No containment action" not in after


def test_triage_status_and_firewall_use_session_data():
    v = Visitor()
    board = next(m for m in v.chat("open the incident triage board") if m["type"] == "widget")
    assert board["props"]["incidents"] == []
    v.smb("8.8.4.4")
    board = next(m for m in v.chat("open the incident triage board") if m["type"] == "widget")
    assert [i["sourceIp"] for i in board["props"]["incidents"]] == ["8.8.4.4"]
    v.act("incident_isolated", incidentId="INC-8.8.4.4")
    assert "8.8.4.4" in v.session.blocked_ips
    rules = next(m for m in v.chat("firewall rules") if m["type"] == "widget")["props"]["rows"]
    assert [r["ips"] for r in rules] == ["8.8.4.4"]
    v.act("unblock_ip", ips=["8.8.4.4"])
    assert next(m for m in v.chat("firewall rules") if m["type"] == "widget")["props"]["rows"] == []
    status = next(m for m in v.chat("status") if m["type"] == "widget")["props"]["data"]
    assert {c["label"]: c["value"] for c in status}["Events analyzed"] == "3"


# ── Containment tells the truth ──────────────────────────────────

@pytest.mark.parametrize("payload", [{"ips": []}, {"ips": ["not-an-ip"]}, {"ips": [1]}, {}, {"ips": ["8.8.4.4", "x"]},
                                     {"ips": ["8.8.4.4"], "strategy": "nuke"}])
def test_invalid_containment_changes_nothing(payload):
    v = Visitor()
    v.smb("8.8.4.4")
    out = v.act("isolate_ip", **payload)
    assert errors(out) and not cases(out)
    assert v.session.blocked_ips == set() and v.session.case_status == "active"


def test_containing_another_address_keeps_the_case_open():
    v = Visitor()
    v.smb("8.8.4.4")
    out = v.act("isolate_ip", ips=["1.2.3.4"], strategy="block")
    assert not cases(out) and "still open" in out[-1]["content"]
    assert v.session.case_status == "active"


def test_rate_limit_scope_and_duration_are_enforced(monkeypatch):
    v = Visitor()
    v.act("isolate_ip", ips=["8.8.4.4"], strategy="rate-limit", duration=1)
    passed = sum(m["type"] == "telemetry" for m in v.smb("8.8.4.4", n=1000))
    assert 50 < passed < 170
    assert v.session.case_status == "", "traffic a rule lets through must not open a case"

    v.act("isolate_ip", ips=["8.8.4.4"], strategy="block", scope="local", duration=1)
    assert not v.smb("8.8.4.4", "10.0.0.5", n=1)
    assert v.smb("8.8.4.4", "1.1.1.1", n=1)

    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 3700)
    assert v.smb("8.8.4.4", "10.0.0.5", n=1)
    assert "8.8.4.4" not in v.session.blocked_ips


def test_attack_can_be_simulated_again_after_containment():
    v = Visitor()
    for _ in range(3):
        v.act("simulate_attack")
        opened = cases(v.ticks(60))
        assert len(opened) == 1
        v.act("isolate_ip", ips=[v.session.sim_attacker], strategy="block")
        assert not v.session.is_attack_active


# ── Limits and malformed input ───────────────────────────────────

def test_workspace_commands_count_towards_the_rate_limit():
    v = Visitor()
    v.smb("8.8.4.4")
    out = [m for _ in range(20) for m in v.chat("report")]
    assert sum("messages a minute" in m.get("content", "") for m in out) == 20 - session.CHATS_PER_MINUTE


def test_new_client_ids_share_the_address_limit():
    allowed = 0
    for i in range(session.CHATS_PER_MINUTE_PER_IP + 20):
        s = session.Session(client_id=f"rotating-{i}")
        s.client_ip = "203.0.113.77"
        allowed += session.allow_chat(s)
    assert allowed == session.CHATS_PER_MINUTE_PER_IP


def test_session_count_is_capped(monkeypatch):
    monkeypatch.setattr(session, "MAX_SESSIONS", 30)
    monkeypatch.setattr(session, "SESSIONS", {})
    online = session.get_or_create("cap-online-0001")
    online.connections = 1
    for i in range(100):
        session.get_or_create(f"cap-check-{i:04d}")
    assert len(session.SESSIONS) <= 30 and "cap-online-0001" in session.SESSIONS


def test_malformed_messages_keep_the_connection():
    with TestClient(main.app) as client, client.websocket_connect("/ws/chat?client=malformed-0001") as ws:
        def reply():
            while (m := ws.receive_json())["type"] in ("telemetry", "agent_mode", "chat"):
                pass
            return m["type"]
        for bad in ([1], "x", {"type": "chat", "content": 5}, {"type": "chat"}, {"type": "action", "payload": None},
                    {"type": "action", "payload": {"action": "kill_process"}}, {"type": "chat", "content": "z" * 5000}):
            ws.send_json(bad)
            assert reply() == "action_error"
        ws.send_text("{not json")
        assert reply() == "action_error"
        ws.send_bytes(b"\x00")
        assert reply() == "action_error"


@pytest.mark.parametrize("change", [{"ts": "²"}, {"ts": "9" * 20}, {"ts": "yesterday"}, {"ts": "1" * 1000},
                                    {"bytes": 10**400}, {"src_ip": 'x"y'}, {"dst_ip": "<script>"}])
def test_ingest_rejects_malformed_values(change):
    event = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "port": 80, "bytes": 1, **change}
    with TestClient(main.app, raise_server_exceptions=False) as client:
        assert client.post("/ingest", json={"events": [event]}).status_code == 422


# ── Detector ─────────────────────────────────────────────────────

@pytest.mark.parametrize("per_second", [0.5, 1, 5, 20])
def test_ssh_brute_force_is_detected(monkeypatch, per_second):
    clock = [time.time()]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    detector, flagged = MLAnomalyDetector(), []
    for _ in range(40):
        clock[0] += 1 / per_second
        flagged.append(detector.classify({"src_ip": "8.8.4.4", "dst_ip": "10.0.0.5", "protocol": "TCP", "port": 22, "bytes": 200}))
    hits = [e for e in flagged if e["is_threat"]]
    assert len(hits) >= 30 and hits[0]["attack_type"] == "BruteForce" and hits[0]["mitre"]["id"] == "T1110"


def test_occasional_ssh_is_not_brute_force(monkeypatch):
    clock = [time.time()]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    detector = MLAnomalyDetector()
    for _ in range(100):
        clock[0] += 10
        assert not detector.classify({"src_ip": "10.0.1.5", "dst_ip": "10.0.0.5", "protocol": "TCP", "port": 22, "bytes": 200})["is_threat"]


# ── Model-written props ──────────────────────────────────────────

@pytest.mark.parametrize("junk", [None, 5, "text", [1, "a"], {"a": {"b": [1]}}, [{"x": 1}], [None], float("nan"), True])
@pytest.mark.parametrize("layout", ["cards", "table", "form", "document", "bogus", None])
def test_dashboard_props_always_have_renderable_shapes(layout, junk):
    props = {"layoutType": layout, **{k: junk for k in ("data", "rows", "columns", "actions", "fields")},
             "blocks": [{"type": t, "content": junk} for t in ("title", "list", "keyvalue", "other")]}
    out = clean_props("DynamicDashboard", props)
    json.dumps(out)
    for key in ("data", "rows", "columns", "actions", "fields", "blocks"):
        assert isinstance(out.get(key, []), list)
    for block in out.get("blocks", []):
        assert isinstance(block["content"], {"list": list, "keyvalue": dict}.get(block["type"], str))
    for item in [*out.get("data", []), *out.get("rows", [])]:
        assert all(isinstance(v, str) for v in item.values())


def test_operator_named_address_is_the_containment_target():
    v = Visitor()
    v.smb("8.8.4.4")
    with session.use_session(v.session):
        assert planner_tools.live_threat_ips("block 10.0.0.5") == ["10.0.0.5"]
        assert planner_tools.live_threat_ips("block it") == ["8.8.4.4"]


# ── Reload, dismissal, responsiveness ────────────────────────────

def test_reconnect_restores_the_open_case():
    v = Visitor()
    v.smb("8.8.4.4")
    with TestClient(main.app) as client, client.websocket_connect(f"/ws/chat?client={v.session.client_id}") as ws:
        ws.receive_json(), ws.receive_json()
        state = ws.receive_json()
    assert state["type"] == "session_state" and state["workspace"]["id"] == v.session.case_id


def test_dismissing_a_case_keeps_the_saved_copy():
    v = Visitor()
    case_id = cases(v.smb("8.8.4.4"))[0]["id"]
    v.act("dismiss_case")
    assert v.session.case_status == ""
    assert cases(v.chat("continue"))[0]["id"] == case_id


def test_slow_embeddings_do_not_block_the_event_loop(monkeypatch):
    v = Visitor()
    original = qdrant_memory.get_embedding
    monkeypatch.setattr(qdrant_memory, "get_embedding", lambda text: (time.sleep(0.4), original(text))[1])
    gaps = []

    async def go():
        async def heartbeat():
            last = time.perf_counter()
            while True:
                await asyncio.sleep(0.01)
                now = time.perf_counter()
                gaps.append(now - last)
                last = now
        task = asyncio.create_task(heartbeat())
        await ws_handler.handle_ws_message(v.manager, v.socket, "c", {"type": "chat", "content": "zzz"})
        for write in list(v.session.pending_history):
            await workspace.finish(write)
        task.cancel()
    v._run(go)
    assert max(gaps) < 0.3
