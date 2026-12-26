"""Panels built from what this session actually detected and did."""

import time
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket

import anomaly_simulator
from connections import ConnectionManager, agent_message
from models import ClassifiedEvent, ContainmentRule, WidgetSpec
from session import current_session
from settings import settings
from widget_props import ROW_ACTIONS, ROW_ADDRESS
from workspace import has_case, show_case


def widget(component: str, widget_id: str, **props: Any) -> WidgetSpec:
    return {"component": component, "id": widget_id, "props": props}


async def show_panel(manager: ConnectionManager, websocket: WebSocket, panel: WidgetSpec, text: str) -> None:
    """Add a panel to the open case, or post it in the chat when no case is open."""
    if has_case():
        layout = current_session().current_workspace.setdefault("layout", [])
        layout[:] = [w for w in layout if w["id"] != panel["id"]] + [panel]
        await manager.send_personal(websocket, agent_message(text))
        await show_case(manager, websocket)
    else:
        await manager.send_personal(websocket, agent_message(text))
        await manager.send_personal(websocket, {"type": "widget", "action": "mount", **panel,
                                                "id": f"{panel['id']}-{uuid.uuid4().hex[:6]}"})


def comparison_panel() -> WidgetSpec:
    """Flagged source against everything else in the recent telemetry window."""
    visitor = current_session()
    events = [event for _, event in visitor.recent_events]
    flagged = [event for event in events if event["src_ip"] == visitor.attacker_ip] if has_case() else [event for event in events if event["is_threat"]]
    flagged_ids = {id(event) for event in flagged}
    others = [event for event in events if id(event) not in flagged_ids]

    def average(group: list[ClassifiedEvent]) -> str:
        return f"{sum(e['bytes'] for e in group) / len(group):,.0f} B/event" if group else "no events"

    who = visitor.attacker_ip if has_case() else "Flagged traffic"
    return widget(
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


def _case_status_text() -> str:
    """A neutralized case is contained only as long as its rule exists."""
    visitor = current_session()
    if visitor.case_status == "neutralized" and visitor.attacker_ip not in visitor.blocked_ips:
        return "Containment ended, not contained now"
    return STATUS_TEXT.get(visitor.case_status, visitor.case_status)


def report_panel() -> WidgetSpec:
    """Incident report from what this session actually detected and did."""
    visitor = current_session()
    actions = visitor.actions_taken or ["No containment action has been taken."]
    if has_case():
        title = f"INCIDENT REPORT: {visitor.case_id}"
        blocks = [
            {"type": "title", "content": title},
            {"type": "section", "content": "1. Overview"},
            {"type": "keyvalue", "content": {
                "Status": _case_status_text(), "Source": visitor.attacker_ip, "Target": visitor.victim_ip,
                "Detections this session": f"{visitor.detections_seen:,} of {visitor.events_seen:,} events"}},
            {"type": "paragraph", "content": visitor.hypothesis},
            {"type": "section", "content": "2. Evidence"},
            {"type": "list", "content": list(visitor.last_evidence)},
            {"type": "section", "content": "3. Actions taken"},
            {"type": "list", "content": list(actions)},
        ]
    else:
        title = "SESSION REPORT"
        blocks = [
            {"type": "title", "content": title},
            {"type": "paragraph", "content": "No investigation is open."},
            {"type": "keyvalue", "content": {"Events analyzed": f"{visitor.events_seen:,}",
                                             "Detections": f"{visitor.detections_seen:,}",
                                             "Contained sources": ", ".join(sorted(visitor.blocked_ips)) or "none"}},
            {"type": "section", "content": "Actions taken"},
            {"type": "list", "content": list(actions)},
        ]
    return widget("DynamicDashboard", "report-widget", title="Executive Incident Report",
                   description=f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC from this session's data",
                   layoutType="document", blocks=blocks)


def source_panel(ip: str) -> WidgetSpec:
    events = [event for _, event in current_session().recent_events if ip in (event["src_ip"], event["dst_ip"])]
    rows = [{"ts": event["ts"][11:19], "src": event["src_ip"], "dst": f"{event['dst_ip']}:{event['port']}", "bytes": f"{event['bytes']:,}",
             "verdict": f"{event['attack_type']} ({event['score']})" if event["is_threat"] else "normal"}
            for event in events[-15:]][::-1]
    return widget("DynamicDashboard", f"source-{ip}", title=f"Activity for {ip}",
                   description=f"{len(events)} recent events, {sum(event['is_threat'] for event in events)} flagged",
                   layoutType="table",
                   columns=[{"key": "ts", "label": "Time (UTC)"}, {"key": "src", "label": "Source"},
                            {"key": "dst", "label": "Destination"}, {"key": "bytes", "label": "Bytes"},
                            {"key": "verdict", "label": "Verdict"}],
                   rows=rows)


def backend_status() -> list[dict]:
    """Overview cards from this session's real counters."""
    visitor = current_session()
    attackers = anomaly_simulator.active_attackers()
    return [
        {"label": "Active attackers", "value": str(len(attackers)), "trendColor": "red" if attackers else "green",
         "trend": "needs action" if attackers else "clear"},
        {"label": "Events analyzed", "value": f"{visitor.events_seen:,}"},
        {"label": "Detections", "value": f"{visitor.detections_seen:,}"},
        {"label": "Contained sources", "value": str(len(visitor.blocked_ips))},
    ]


def metrics_panel() -> WidgetSpec:
    return widget("DynamicDashboard", "metrics-widget", title="Security Metrics",
                  description="Live values from this session. CPU, memory and other host metrics are not collected.",
                  layoutType="cards", data=backend_status())


def rules_panel() -> WidgetSpec:
    """The containment rules in force now, each with a button to remove it."""
    anomaly_simulator.expire_containment()
    visitor = current_session()
    rows = []
    for i, ip in enumerate(sorted(visitor.blocked_ips)):
        rule = visitor.containment.get(ip) or ContainmentRule(expires=time.time())
        rows.append({
            "id": f"FW-{100 + i}", "ips": ip, "strategy": rule.strategy.upper(),
            "timestamp": f"{max(0.0, rule.expires - time.time()) / 3600:.1f}h left, {rule.scope}", ROW_ADDRESS: ip,
        })
    return widget("DynamicDashboard", "rules-widget", title="Active Firewall Rules",
                  description="Rules currently enforced" if rows else "Nothing is contained in this session.",
                  layoutType="table",
                  columns=[{"key": "id", "label": "Rule ID"}, {"key": "ips", "label": "Isolated IPs"},
                           {"key": "strategy", "label": "Strategy"}, {"key": "timestamp", "label": "Status"}],
                  rows=rows, actions=[ROW_ACTIONS["unblock_ip"]])


def talkers_panel() -> WidgetSpec:
    """The sources that sent the most bytes in the recent telemetry window."""
    visitor = current_session()
    events = [event for _, event in visitor.recent_events]
    by_source: dict[str, list[ClassifiedEvent]] = {}
    for event in events:
        by_source.setdefault(event["src_ip"], []).append(event)
    ranked = sorted(by_source.items(), key=lambda item: sum(e["bytes"] for e in item[1]), reverse=True)
    rows = [{"ip": ip, "bytes": f"{sum(e['bytes'] for e in sent):,}", "events": f"{len(sent):,}",
             "flagged": f"{sum(e['is_threat'] for e in sent):,}"} for ip, sent in ranked[:settings.max_panel_rows]]
    for row in rows:  # only flagged sources that are not contained yet get the button
        if row["flagged"] != "0" and row["ip"] not in visitor.blocked_ips:
            row[ROW_ADDRESS] = row["ip"]
    return widget("DynamicDashboard", "talkers-widget", title="Top Talkers",
                  description=f"Sources by bytes sent, last {len(events):,} events", layoutType="table",
                  columns=[{"key": "ip", "label": "Source"}, {"key": "bytes", "label": "Bytes"},
                           {"key": "events", "label": "Events"}, {"key": "flagged", "label": "Flagged"}],
                  rows=rows, actions=[ROW_ACTIONS["isolate_ip"]] if any(ROW_ADDRESS in row for row in rows) else [])


def detections_panel() -> WidgetSpec:
    latest = [event for _, event in current_session().recent_detections][-settings.max_panel_rows:][::-1]
    rows = [{"ts": event["ts"][11:19], "src": event["src_ip"], "dst": f"{event['dst_ip']}:{event['port']}",
             "kind": event["attack_type"] or "", "score": str(event["score"])} for event in latest]
    return widget("DynamicDashboard", "detections-widget", title="Latest Detections",
                  description="Events the detector flagged in this session" if rows else "Nothing has been flagged in this session.",
                  layoutType="table",
                  columns=[{"key": "ts", "label": "Time (UTC)"}, {"key": "src", "label": "Source"},
                           {"key": "dst", "label": "Destination"}, {"key": "kind", "label": "Attack type"},
                           {"key": "score", "label": "Score"}],
                  rows=rows)
