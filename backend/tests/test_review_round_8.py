"""Regression tests for the review of PR #55."""

import asyncio

import main
import session
from panels import report_panel
from test_audit_regressions import FakeSocket, Visitor


def _report_status(visitor):
    with session.use_session(visitor.session):
        blocks = report_panel()["props"]["blocks"]
    return next(b["content"]["Status"] for b in blocks if b["type"] == "keyvalue")


def test_the_report_says_when_containment_ended():
    v = Visitor()
    v.smb("8.8.4.4")
    v.act("isolate_ip", ips=["8.8.4.4"], strategy="block")
    assert _report_status(v) == "Contained"
    v.act("unblock_ip", ips=["8.8.4.4"])
    assert "not contained now" in _report_status(v)


class GatedSocket(FakeSocket):
    """A browser that takes nothing until the gate opens."""
    def __init__(self):
        super().__init__()
        self.gate = asyncio.Event()

    async def send_json(self, message):
        await self.gate.wait()
        await super().send_json(message)


def test_a_slow_visitor_is_told_once_how_many_events_were_skipped(monkeypatch):
    client_id = "slow-ingest-visitor"
    batch = main.IngestBatch(events=[{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "port": 443, "bytes": 100}] * 5)
    monkeypatch.setattr(main, "settings", main.settings.model_copy(update={"ingest_wait_seconds": 0.05}))

    async def go():
        sock = GatedSocket()
        monkeypatch.setitem(main.manager.active_connections, client_id, sock)
        monkeypatch.setitem(main.manager.owner, client_id, client_id)

        async def fall_behind():
            sock.gate.clear()
            for _ in range(3):  # the first is being sent, the next two are skipped
                await main.ingest(batch)
            sock.gate.set()
            await asyncio.wait(main._deliveries.values())
        await fall_behind()
        assert "skipped" in sock.sent[-1]["content"]  # told at once, even if no more batches follow
        await main.ingest(batch)
        await fall_behind()  # soon after the first notice
        await main.ingest(batch)
        main._deliveries.clear()
        return sock.sent
    sent = asyncio.run(go())
    notices = [m["content"] for m in sent if m["type"] == "chat" and "skipped" in m["content"]]
    assert len(notices) == 1 and "**10** network events" in notices[0]
    assert session.SESSIONS[client_id].missed_events == 10  # kept for the next notice
