"""Regression tests for the review of PR #57: a model never supplies the data in a panel."""

import asyncio
import json
import sys
from pathlib import Path

import pytest

import connections
import main
import planner_tools
import session
from test_audit_regressions import FakeSocket, Visitor
from test_review_round_6 import StalledSocket
from widget_props import ROW_ADDRESS

sys.path.insert(0, str(Path(main.__file__).parent / "eval"))
from run_eval import content_problems  # noqa: E402

# What gpt-oss-120b sent on the live site while nothing was blocked.
INVENTED = {"layoutType": "table", "data": [{
    "columns": [{"key": "ip", "label": "IP Address"}, {"key": "reason", "label": "Reason"}],
    "rows": [{"ip": "192.0.2.45", "reason": "Port scan"}], "actions": [{"action": "clear_memory", "label": "Refresh"}]}]}


def _panel(visitor, text="", title="Panel", **call):
    with session.use_session(visitor.session):
        parsed = planner_tools.parse_widget_batch(json.dumps({"widgets": [{"component": "DynamicDashboard", "title": title, **call}]}))
        return planner_tools.widget_message(parsed[0].model_dump(), text)["props"]


@pytest.mark.parametrize("view", [*planner_tools.DATA_VIEWS, "form", "bogus", ""])
def test_nothing_a_model_writes_reaches_a_data_panel(view):
    shown = json.dumps(_panel(Visitor(), view=view, title="Blocked IP Addresses", props=INVENTED))
    assert "192.0.2.45" not in shown and "Port scan" not in shown and "clear_memory" not in shown


@pytest.mark.parametrize("text,title,expected", [
    ("show blocked ips", "Blocked IP Addresses", "Active Firewall Rules"),
    ("write an executive summary", "Executive Summary", "Executive Incident Report"),
    ("table of the top talkers", "Top Talkers", "Top Talkers"),
    ("list recent alerts", "Alerts", "Latest Detections"),
    ("show me key metrics", "KPIs", "Security Metrics"),
])
def test_a_call_without_a_view_still_gets_the_right_panel(text, title, expected):
    assert _panel(Visitor(), text, title=title, props=INVENTED)["title"] == expected


def test_panels_show_what_the_session_recorded():
    v = Visitor()
    v.smb("8.8.4.4")
    talkers = _panel(v, view="top_talkers")
    assert talkers["rows"][0]["ip"] == talkers["rows"][0][ROW_ADDRESS] == "8.8.4.4"
    assert talkers["rows"][0]["bytes"] == "180,000" and talkers["actions"][0]["label"] == "Block"
    assert [r["src"] for r in _panel(v, view="detections")["rows"]] == ["8.8.4.4"] * v.session.detections_seen
    v.act("isolate_ip", ips=["8.8.4.4"], strategy="block")
    assert [r["ips"] for r in _panel(v, view="firewall_rules")["rows"]] == ["8.8.4.4"]
    assert not _panel(v, view="top_talkers")["actions"]  # already contained


def test_a_form_may_come_wrapped_in_data():
    props = _panel(Visitor(), view="form", props={"data": [{"fields": [{"name": "hours", "type": "number", "value": 4}]}]})
    assert props["layoutType"] == "form" and props["fields"][0]["name"] == "hours"


def test_the_eval_rejects_what_the_live_site_showed():
    def reply(**props):
        return [{"type": "widget", "component": "DynamicDashboard", "props": props}]
    garbled = {"layoutType": "table", "columns": [{"key": "columns", "label": "columns"}, {"key": "rows", "label": "rows"}], "rows": []}
    assert content_problems({"prompt": "show blocked ips"}, reply(title="Blocked", **garbled))
    assert content_problems({"prompt": "summary"}, reply(title="Summary", layoutType="document", blocks=[]))
    assert content_problems({"prompt": "is anything blocked?"}, [{"type": "chat", "content": "Yes, 192.0.2.45 is blocked."}])
    assert content_problems({"prompt": "show blocked ips", "panel": "Active Firewall Rules"}, reply(title="Other", layoutType="cards", data=[{}]))
    assert not content_problems({"prompt": "block 192.0.2.45"}, [{"type": "chat", "content": "Ready to contain 192.0.2.45."}])


def test_a_dropped_visitor_is_told_about_skipped_events_after_reconnecting(monkeypatch):
    client_id = "dropped-ingest-visitor"
    fast = main.settings.model_copy(update={"ingest_wait_seconds": 0.05, "send_timeout_seconds": 0.3})
    monkeypatch.setattr(main, "settings", fast)
    monkeypatch.setattr(connections, "settings", fast)
    monkeypatch.setitem(main.manager.active_connections, client_id, StalledSocket())
    monkeypatch.setitem(main.manager.owner, client_id, client_id)
    batch = main.IngestBatch(events=[{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "port": 443, "bytes": 100}] * 5)
    back = FakeSocket()

    async def go():
        for _ in range(3):
            await main.ingest(batch)
        await asyncio.wait(main._deliveries.values())
        assert client_id not in main.manager.connected_client_ids()
        monkeypatch.setitem(main.manager.active_connections, "back", back)
        monkeypatch.setitem(main.manager.owner, "back", client_id)
        await main.ingest(batch)
        main._deliveries.clear()
    asyncio.run(go())
    assert [m for m in back.sent if m["type"] == "chat" and "**10** network events" in m["content"]]
