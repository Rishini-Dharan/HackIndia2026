"""Regression tests for the sixth review."""

import asyncio
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import anomaly_simulator as sim
import connections
import main
import qdrant_memory
import session
import workspace
from scripted_planner import scripted_route
from settings import settings
from test_audit_regressions import FakeSocket, Visitor


# ── Slow browsers ────────────────────────────────────────────────

class StalledSocket(FakeSocket):
    closed = False

    async def send_json(self, message):
        await asyncio.sleep(60)

    async def close(self, code=1000):
        self.closed = True


def _two_visitors(name):
    manager, stalled, healthy = connections.ConnectionManager(), StalledSocket(), FakeSocket()
    for client_id, sock in ((f"{name}-stalled", stalled), (f"{name}-healthy", healthy)):
        session.get_or_create(client_id)
        manager.active_connections[client_id], manager.owner[client_id] = sock, client_id
    return manager, stalled, healthy


def test_a_stalled_browser_does_not_stop_telemetry_for_others(monkeypatch):
    monkeypatch.setattr(sim, "LAST_INGEST_AT", 0)  # an earlier test may have paused the simulator
    manager, _, healthy = _two_visitors("tick")

    async def go():
        task = asyncio.create_task(sim.anomaly_simulator(manager))
        await asyncio.sleep(1.8)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    asyncio.run(go())
    assert sum(m["type"] == "telemetry" for m in healthy.sent) >= 6  # at least three ticks


def test_a_stalled_browser_is_disconnected(monkeypatch):
    monkeypatch.setattr(connections, "settings", SimpleNamespace(send_timeout_seconds=0.05))
    manager, stalled, _ = _two_visitors("drop")

    async def go():
        with session.use_session(session.get_or_create("drop-stalled")):
            await manager.broadcast({"type": "x"})
        await asyncio.sleep(0.01)
    asyncio.run(go())
    assert stalled.closed and manager.connected_client_ids() == {"drop-healthy"}


# ── Message limit ────────────────────────────────────────────────

def test_a_message_flood_closes_the_connection():
    client_id = "flood-visitor-0001"
    with TestClient(main.app) as client, client.websocket_connect(f"/ws/chat?client={client_id}") as ws:
        session.get_or_create(client_id).message_times.extend([time.time()] * settings.messages_per_minute)
        ws.send_text("not json")
        with pytest.raises(WebSocketDisconnect) as closed:
            while True:
                ws.receive_json()
    assert closed.value.code == 1008


# ── Restored cases ───────────────────────────────────────────────

def _contained_then_restarted():
    v = Visitor()
    v.smb("8.8.4.4")
    v.act("isolate_ip", ips=["8.8.4.4"], strategy="block")
    del session.SESSIONS[v.session.client_id]
    v.session = session.get_or_create(v.session.client_id)
    return v, v.chat("continue")


def test_a_restored_case_does_not_claim_a_rule_that_is_gone():
    v, sent = _contained_then_restarted()
    case = next(m["workspace"] for m in sent if m["type"] == "workspace_mount")
    assert "8.8.4.4 was contained earlier. That rule has ended" in case["hypothesis"] and "blocked" not in case["hypothesis"]
    assert [w["component"] for w in case["layout"]] == ["LiveTrafficChart", "MitigationAction"]
    assert case["layout"][1]["props"]["threatIps"] == ["8.8.4.4"]


def test_a_case_saved_with_the_old_wording_is_corrected_too():
    v = Visitor()
    v.smb("8.8.4.4")
    with session.use_session(v.session):
        v.session.current_workspace.update(hypothesis="8.8.4.4 is blocked.", threatType="Ransomware (Neutralized)")
        workspace.start_saving_case("neutralized").result()
        v.session.case_status = ""
    sent = v.chat("continue")
    assert "is blocked" not in str(sent) and "rule has ended" in str(sent)


def test_a_restored_case_can_be_contained_again():
    v, _ = _contained_then_restarted()
    v.act("isolate_ip", ips=["8.8.4.4"], strategy="block")
    case = v.session.current_workspace
    assert "rule has ended" not in case["hypothesis"] and case["threatType"].count("Neutralized") == 1


def test_a_restored_case_with_an_active_rule_is_unchanged():
    v = Visitor()
    v.smb("8.8.4.4")
    v.act("isolate_ip", ips=["8.8.4.4"], strategy="block")
    v.act("dismiss_case")
    v.chat("continue")
    assert "rule has ended" not in v.session.current_workspace["hypothesis"]


# ── Keyword planner ──────────────────────────────────────────────

@pytest.mark.parametrize("text", ["block the host that was isolated yesterday", "block 8.8.4.4, it was blocked before"])
def test_an_order_to_block_wins_over_the_word_blocked(text):
    assert asyncio.run(scripted_route(text))[-1]["component"] == "MitigationAction"


def test_no_rules_is_said_plainly():
    with session.use_session(Visitor().session):
        assert "Nothing is contained" in asyncio.run(scripted_route("unblock 8.8.4.4"))[0]["content"]


# ── Memory ───────────────────────────────────────────────────────

def test_openai_vectors_are_not_used_in_a_gemini_collection(monkeypatch):
    def refuse(*args, **kwargs):
        assert "openai" not in args[0]
        raise RuntimeError
    monkeypatch.setattr(qdrant_memory, "GEMINI_API_KEY", "g")
    monkeypatch.setattr(qdrant_memory, "OPENAI_API_KEY", "o")
    monkeypatch.setattr(qdrant_memory, "EMBEDDING_DIM", 3072)
    monkeypatch.setattr(qdrant_memory.httpx, "post", refuse)
    assert len(qdrant_memory.get_embedding("x")) == 3072


def test_chats_are_not_stored_and_old_ones_are_deleted():
    v = Visitor()
    v.chat("hello there")
    with session.use_session(v.session):
        assert qdrant_memory.search_memory("hello", limit=50) == []
        qdrant_memory.add_memory("User asked: hi", "chat_history")
        qdrant_memory.add_memory("a case", "investigations")
        qdrant_memory._prepare_collection(qdrant_memory.qdrant_client)
        assert [m["category"] for m in qdrant_memory.search_memory("hi", limit=50)] == ["investigations"]
