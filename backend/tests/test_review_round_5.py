"""Regression tests for the December 2026 review of the merged project."""

import asyncio

import pytest

import session
from scripted_planner import scripted_route
from test_audit_regressions import Visitor
from widget_props import ROW_ADDRESS, clean_props


def _table(actions, row):
    return clean_props("DynamicDashboard", {"layoutType": "table", "rows": [row], "actions": actions})


# ── Table buttons ────────────────────────────────────────────────

def test_a_table_button_cannot_disguise_another_action():
    props = _table([{"action": "clear_memory", "label": "Refresh"}, {"action": "isolate_ip", "label": "Refresh"}], {"IP": "8.8.4.4"})
    assert [(a["action"], a["label"]) for a in props["actions"]] == [("isolate_ip", "Block")]


def test_a_table_button_acts_on_the_address_its_row_shows():
    v = Visitor()
    row = _table([{"action": "isolate_ip"}], {"IP": "8.8.4.4", "Count": 3})["rows"][0]
    v.act("isolate_ip", ips=[row[ROW_ADDRESS]])
    assert v.session.blocked_ips == {"8.8.4.4"}


@pytest.mark.parametrize("row", [{"Source": "8.8.4.4", "Target": "192.168.1.10"}, {"Name": "gateway"}, {"Name": "gateway", ROW_ADDRESS: "8.8.4.4"}])
def test_a_row_without_exactly_one_visible_address_has_no_button_target(row):
    props = clean_props("DynamicDashboard", {"layoutType": "table", "rows": [row], "actions": [{"action": "isolate_ip"}],
                                             "columns": [k for k in row if k != ROW_ADDRESS]})
    assert ROW_ADDRESS not in props["rows"][0]


def test_the_rules_table_can_unblock():
    v = Visitor()
    v.act("isolate_ip", ips=["8.8.4.4"])
    with session.use_session(v.session):
        table = asyncio.run(scripted_route("unblock 8.8.4.4"))[-1]["props"]
    assert [a["action"] for a in table["actions"]] == ["unblock_ip"]
    v.act("unblock_ip", ips=[table["rows"][0][ROW_ADDRESS]])
    assert not v.session.blocked_ips


# ── Keyword planner ──────────────────────────────────────────────

@pytest.mark.parametrize("text", ["what is a blockchain?", "how do I deliver a talk"])
def test_keywords_do_not_match_inside_other_words(text):
    assert [m["type"] for m in asyncio.run(scripted_route(text))] == ["chat"]


# ── Quarantine ───────────────────────────────────────────────────

def _delivered(messages):
    return sum(m["type"] == "telemetry" for m in messages)


def test_quarantine_also_stops_traffic_to_the_host():
    v = Visitor()
    v.act("isolate_ip", ips=["192.168.1.10"], strategy="quarantine")
    assert _delivered(v.smb("8.8.4.4")) == 0 and v.session.case_status != "active"
    assert _delivered(v.smb("8.8.4.4", dst="192.168.1.11")) == 3
    v.act("unblock_ip", ips=["192.168.1.10"])
    assert _delivered(v.smb("8.8.4.4")) == 3


def test_blocking_an_address_does_not_stop_traffic_sent_to_it():
    v = Visitor()
    v.act("isolate_ip", ips=["192.168.1.10"], strategy="block")
    assert _delivered(v.smb("8.8.4.4")) == 3


def test_a_reconnecting_browser_learns_what_is_quarantined():
    from ws_handler import session_state
    v = Visitor()
    v.act("isolate_ip", ips=["192.168.1.10"], strategy="quarantine")
    v.act("isolate_ip", ips=["8.8.4.4"], strategy="block")
    with session.use_session(v.session):
        assert session_state()["quarantinedIps"] == ["192.168.1.10"]
