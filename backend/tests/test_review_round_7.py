"""Regression tests for the review of PR #54."""

import asyncio
import re
import time
from pathlib import Path

import pytest

import anomaly_simulator as sim
import main
import session
from scripted_planner import scripted_route
from settings import Settings, settings
from test_audit_regressions import FakeSocket, Visitor
from test_review_round_6 import StalledSocket


def _contained():
    v = Visitor()
    v.smb("8.8.4.4")
    v.act("isolate_ip", ips=["8.8.4.4"], strategy="block")
    return v


def _last_case(sent):
    return [m["workspace"] for m in sent if m["type"] == "workspace_mount"][-1]


# ── A rule that ends while its case is on screen ─────────────────

def _assert_ended(case):
    assert case["status"] == "containment_ended" and "Neutralized" not in case["threatType"]
    assert "rule has ended" in case["hypothesis"] and "(contained)" not in str(case)


def test_removing_the_rule_updates_the_case():
    _assert_ended(_last_case(_contained().act("unblock_ip", ips=["8.8.4.4"])))


def test_an_expired_rule_updates_the_case():
    v = _contained()
    v.session.containment["8.8.4.4"].expires = time.time() - 1
    _assert_ended(_last_case(v._run(lambda: sim._tick_for(v.manager, v.session.client_id, simulate=False))))


def test_removing_another_rule_leaves_the_case_alone():
    v = _contained()
    v.act("isolate_ip", ips=["1.1.1.1"], strategy="block")
    assert not [m for m in v.act("unblock_ip", ips=["1.1.1.1"]) if m["type"] == "workspace_mount"]
    assert v.session.current_workspace["status"] == "neutralized"


def test_containing_again_neutralizes_the_case_again():
    v = _contained()
    v.act("unblock_ip", ips=["8.8.4.4"])
    case = _last_case(v.act("isolate_ip", ips=["8.8.4.4"], strategy="block"))
    assert case["status"] == "neutralized" and case["threatType"] == "Ransomware (Neutralized)"


def test_the_saved_case_answer_says_whether_the_rule_is_active():
    v = _contained()

    def answer():
        with session.use_session(v.session):
            return asyncio.run(scripted_route("show my saved cases"))[0]["content"]
    assert "8.8.4.4 is contained now" in answer()
    v.act("unblock_ip", ips=["8.8.4.4"])
    assert "rule has ended" in answer() and "Watching for traffic" not in answer()


# ── Ingest with a slow browser ───────────────────────────────────

def test_a_stalled_browser_does_not_hold_up_ingest(monkeypatch):
    stalled, healthy = StalledSocket(), FakeSocket()
    for client_id, sock in (("ingest-stalled", stalled), ("ingest-healthy", healthy)):
        monkeypatch.setitem(main.manager.active_connections, client_id, sock)
        monkeypatch.setitem(main.manager.owner, client_id, client_id)
    batch = main.IngestBatch(events=[{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "port": 443, "bytes": 100}])

    async def go():
        started = time.perf_counter()
        for _ in range(2):
            assert (await main.ingest(batch))["accepted"] == 1
        elapsed = time.perf_counter() - started
        for delivery in main._deliveries.values():
            delivery.cancel()
        main._deliveries.clear()
        return elapsed
    assert asyncio.run(go()) < 2 * settings.ingest_wait_seconds + 0.5
    assert sum(m["type"] == "telemetry" for m in healthy.sent) == 2
    assert settings.ingest_wait_seconds < settings.ingest_takeover_seconds


# ── Settings ─────────────────────────────────────────────────────

@pytest.mark.parametrize("env,expected", [({"QG_HISTORY_WORKERS": "7"}, 7), ({"QG_HISTORY_WORKERS": "7", "QG_LOW_PRIORITY_WORKERS": "2"}, 2)])
def test_old_setting_names_still_work(monkeypatch, env, expected):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert Settings.from_env().low_priority_workers == expected


def test_the_chat_box_has_the_same_limit_as_the_server():
    config = Path(__file__).resolve().parents[2] / "frontend" / "src" / "store" / "config.ts"
    found = re.search(r"MAX_CHAT_CHARS = (\d+)", config.read_text(encoding="utf-8"))
    assert found and int(found.group(1)) == Settings().max_chat_chars
