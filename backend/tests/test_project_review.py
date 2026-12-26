"""Regression tests for the whole-project review."""

import asyncio
import json
import time

import pytest
from fastapi.testclient import TestClient
from qdrant_client import QdrantClient
from starlette.websockets import WebSocketDisconnect

import anomaly_simulator as sim
import llm_orchestrator as llm
import main
import qdrant_memory
import session
from connections import ConnectionManager
from log_privacy import error_name
from scripted_planner import scripted_route
from settings import settings
from test_audit_regressions import Visitor, errors


def test_saved_cases_reach_the_planner_after_a_long_chat():
    with session.use_session(session.get_or_create("review-long-chat")):
        question = "what happened with the ransomware from 45.33.12.99"
        qdrant_memory.add_investigation("INV-1", "active", ["SMB traffic"], "Ransomware from 45.33.12.99", "block", "")
        for i in range(12):
            qdrant_memory.add_memory(f"User asked: {question} {i}", "chat_history", {})
        notes = qdrant_memory.search_memory(question, limit=3, category=llm.NOTE_CATEGORIES)
    assert [n["category"] for n in notes] == ["investigations"]


def test_attacker_stays_listed_after_a_thousand_ordinary_events():
    v = Visitor()
    now = time.time()
    attack = {"src_ip": "8.8.4.4", "dst_ip": "192.168.1.10", "ts": "2026-01-01T00:00:00", "bytes": 1,
              "is_threat": True, "attack_type": "DDoS", "score": 0.99}
    with session.use_session(v.session):
        v.session.recent_detections.extend([(now, attack)] * sim.ALERT_MIN_DETECTIONS)
        v.session.recent_events.extend([(now, {**attack, "src_ip": "10.0.0.9", "is_threat": False})] * 1000)
        assert sim.active_attackers() == ["8.8.4.4"]
        assert [i["sourceIp"] for i in sim.build_incidents()] == ["8.8.4.4"]
        assert "1 active attacker" in sim.build_topology()["summary"]


# ── Connection limits ────────────────────────────────────────────

def test_connection_slots_are_limited_and_returned():
    manager = ConnectionManager()
    assert all(manager.reserve("1.1.1.1") for _ in range(settings.max_connections_per_ip))
    assert not manager.reserve("1.1.1.1")
    assert manager.reserve("2.2.2.2"), "another address is unaffected"
    while manager.reserve(None):
        pass
    assert manager.open_slots == settings.max_connections
    manager.release("1.1.1.1")
    assert manager.reserve("1.1.1.1")


def test_refused_connection_creates_no_session_and_closing_frees_the_slot(monkeypatch):
    monkeypatch.setattr(main, "manager", ConnectionManager())
    with TestClient(main.app) as client:
        for _ in range(settings.max_connections_per_ip - 1):
            assert main.manager.reserve("testclient")
        with client.websocket_connect("/ws/chat?client=review-first") as ws:
            ws.receive_json()
            with pytest.raises(WebSocketDisconnect):
                with client.websocket_connect("/ws/chat?client=review-refused"):
                    pass
        assert "review-refused" not in session.SESSIONS
        with client.websocket_connect("/ws/chat?client=review-second") as ws:
            assert ws.receive_json()["type"] == "chat"


# ── /ingest is guarded before its body is read ───────────────────

def test_ingest_checks_the_token_before_the_body(monkeypatch):
    monkeypatch.setattr(main, "INGEST_TOKEN", "s3cret")
    with TestClient(main.app) as client:
        assert client.post("/ingest", content=b"not json").status_code == 401
        assert client.post("/ingest", content=b"not json", headers={"X-Ingest-Token": "s3cret"}).status_code == 422


@pytest.mark.parametrize("chunked", [False, True])
def test_oversized_ingest_is_refused(chunked):
    body = json.dumps({"events": [{"x": "a" * settings.max_ingest_bytes}]}).encode()
    chunks = (body[i:i + 65536] for i in range(0, len(body), 65536))
    with TestClient(main.app) as client:
        response = client.post("/ingest", content=chunks if chunked else body, headers={"Content-Type": "application/json"})
    assert response.status_code == 413


# ── Cloud storage outages ────────────────────────────────────────

@pytest.fixture
def cloud_outage(monkeypatch):
    """The server started without its cloud store. Returns that store, to come back later."""
    temporary, cloud = QdrantClient(":memory:"), QdrantClient(":memory:")
    qdrant_memory._prepare_collection(temporary)
    monkeypatch.setattr(qdrant_memory, "CLOUD_CONFIGURED", True)
    monkeypatch.setattr(qdrant_memory, "STORE", "in-memory")
    monkeypatch.setattr(qdrant_memory, "_LOCK", qdrant_memory._LOCK)
    monkeypatch.setattr(qdrant_memory, "qdrant_client", temporary)
    monkeypatch.setattr(qdrant_memory, "_connect_to_cloud", lambda: cloud)
    return cloud


def test_saves_made_during_an_outage_move_to_the_cloud(cloud_outage):
    v = Visitor()
    v.smb("8.8.4.4")
    sent = v.act("isolate_ip", ips=["8.8.4.4"], strategy="block")
    assert any("temporary memory" in m.get("content", "") for m in sent)
    qdrant_memory.reconnect_to_cloud()
    assert qdrant_memory.qdrant_client is cloud_outage and not qdrant_memory.storage_is_temporary()
    with session.use_session(v.session):
        assert qdrant_memory.get_latest_investigation()["status"] == "neutralized"
        assert qdrant_memory.clear_memories()


def test_failed_reconnect_keeps_the_temporary_store(cloud_outage, monkeypatch):
    temporary = qdrant_memory.qdrant_client
    monkeypatch.setattr(cloud_outage, "upsert", lambda *a, **k: (_ for _ in ()).throw(ConnectionError()))
    with session.use_session(session.get_or_create("review-reconnect")):
        qdrant_memory.add_memory("kept", "investigations", {})
        with pytest.raises(ConnectionError):
            qdrant_memory.reconnect_to_cloud()
        assert qdrant_memory.qdrant_client is temporary and qdrant_memory.storage_is_temporary()
        assert qdrant_memory.search_memory("kept")


def test_outage_is_never_reported_as_nothing_saved_or_deleted(cloud_outage):
    v = Visitor()
    assert "can't be read" in errors(v.chat("continue"))[0]["content"]
    assert "could **not** be deleted" in errors(v.act("clear_memory"))[0]["content"]


def test_error_name_leaves_out_the_message():
    try:
        raise ValueError("visitor text")
    except ValueError as e:
        name = error_name(e)
    assert name.startswith("ValueError at test_project_review.py:") and "visitor" not in name


def test_simulation_button_state_comes_from_the_server():
    v = Visitor()
    assert "simulation_started" in [m["type"] for m in v.act("simulate_attack")]
    assert "simulation_stopped" in [m["type"] for m in v.act("stop_simulation")]


@pytest.mark.parametrize("text", ["Mitigate the attack", "block the traffic from that host", "isolate the threat"])
def test_keyword_planner_puts_containment_before_the_attack_map(text):
    replies = asyncio.run(scripted_route(text))
    assert [m["component"] for m in replies if m["type"] == "widget"] == ["MitigationAction"]


@pytest.mark.parametrize("text", ["show the firewall block rules", "show the block list", "list active blocks", "show blocked IPs",
                                  "which IPs are blocked?", "is anything isolated?", "unblock 8.8.4.4"])
def test_keyword_planner_shows_rules_instead_of_containment(text):
    replies = asyncio.run(scripted_route(text))
    assert [m["component"] for m in replies if m["type"] == "widget"] == ["DynamicDashboard"]


# ── Sources the operator has dealt with ──────────────────────────

def test_false_positive_source_is_not_offered_for_containment():
    v = Visitor()
    v.smb("8.8.4.4")
    v.chat("this is a false positive")
    v.smb("8.8.4.4")  # still sending while its alerts are paused
    with session.use_session(v.session):
        assert sim.active_attackers() == [] and sim.build_incidents() == []
        assert "No active threats" in sim.build_topology()["summary"]
        v.session.dismissed["8.8.4.4"] -= sim.DISMISS_SECONDS
        assert sim.active_attackers() == ["8.8.4.4"], "listed again once the pause ends"


def test_dismissed_case_keeps_its_attacker_in_triage():
    v = Visitor()
    v.smb("8.8.4.4")
    v.act("dismiss_case")
    with session.use_session(v.session):
        assert [i["sourceIp"] for i in sim.build_incidents()] == ["8.8.4.4"]


def test_unblocked_source_needs_new_detections():
    v = Visitor()
    v.smb("8.8.4.4")
    v.smb("1.1.1.1")
    v.act("isolate_ip", ips=["8.8.4.4"], strategy="block")
    v.act("unblock_ip", ips=["8.8.4.4"])
    with session.use_session(v.session):
        assert sim.active_attackers() == ["1.1.1.1"]


def test_planner_sees_only_the_newest_save_of_a_case():
    saves = [{"case_id": "INV-1", "timestamp": "2026-01-01", "text": "active"}, {"text": "blocked it"},
             {"case_id": "INV-1", "timestamp": "2026-01-02", "text": "neutralized"}, {"text": "form"}, {"text": "extra"}]
    assert [m["text"] for m in llm._newest_per_case(saves, 3)] == ["neutralized", "blocked it", "form"]


@pytest.mark.parametrize("address, network", [
    ("2001:db8:0:1::1", "2001:db8:0:1::/64"), ("2001:db8:0:1:ffff::9", "2001:db8:0:1::/64"),
    ("::ffff:1.2.3.4", "1.2.3.4"), ("1.2.3.4", "1.2.3.4"), ("testclient", "testclient"), (None, None)])
def test_ipv6_visitors_are_limited_by_network(address, network):
    assert main._network_of(address) == network


def test_collection_setup_is_retried_without_leaving_the_cloud(monkeypatch):
    attempts = []

    def prepare(client):
        attempts.append(client)
        if len(attempts) == 1:
            raise ConnectionError
    monkeypatch.setattr(qdrant_memory, "CLOUD_CONFIGURED", True)
    monkeypatch.setattr(qdrant_memory, "STORE", "qdrant-cloud")
    monkeypatch.setattr(qdrant_memory, "COLLECTION_READY", False)
    monkeypatch.setattr(qdrant_memory, "_prepare_collection", prepare)
    monkeypatch.setattr(qdrant_memory, "settings", settings.model_copy(update={"qdrant_retry_seconds": 0.01}))
    asyncio.run(asyncio.wait_for(qdrant_memory.keep_trying_cloud(), 5))
    assert len(attempts) == 2 and qdrant_memory.COLLECTION_READY
