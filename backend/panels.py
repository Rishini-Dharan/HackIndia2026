"""Panels built from what this session actually detected and did."""

import uuid
from datetime import datetime, timezone

from connections import agent_message
from session import S
from workspace import has_case, show_case


def widget(component: str, widget_id: str, **props) -> dict:
    return {"component": component, "id": widget_id, "props": props}


async def show_panel(manager, websocket, panel: dict, text: str):
    """Add a panel to the open case, or post it in the chat when no case is open."""
    if has_case():
        layout = S().current_workspace.setdefault("layout", [])
        layout[:] = [w for w in layout if w["id"] != panel["id"]] + [panel]
        await manager.send_personal(websocket, agent_message(text))
        await show_case(manager, websocket)
    else:
        await manager.send_personal(websocket, agent_message(text))
        await manager.send_personal(websocket, {"type": "widget", "action": "mount", **panel,
                                                "id": f"{panel['id']}-{uuid.uuid4().hex[:6]}"})


def comparison_panel() -> dict:
    """Flagged source against everything else in the recent telemetry window."""
    visitor = S()
    events = [ev for _, ev in visitor.recent_events]
    flagged = [ev for ev in events if ev["src_ip"] == visitor.attacker_ip] if has_case() else [ev for ev in events if ev["is_threat"]]
    flagged_ids = {id(ev) for ev in flagged}
    others = [ev for ev in events if id(ev) not in flagged_ids]

    def average(group):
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


def report_panel() -> dict:
    """Incident report from what this session actually detected and did."""
    visitor = S()
    actions = visitor.actions_taken or ["No containment action has been taken."]
    if has_case():
        title = f"INCIDENT REPORT: {visitor.case_id}"
        blocks = [
            {"type": "title", "content": title},
            {"type": "section", "content": "1. Overview"},
            {"type": "keyvalue", "content": {
                "Status": STATUS_TEXT.get(visitor.case_status, visitor.case_status), "Source": visitor.attacker_ip, "Target": visitor.victim_ip,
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


def source_panel(ip: str) -> dict:
    events = [ev for _, ev in S().recent_events if ip in (ev["src_ip"], ev["dst_ip"])]
    rows = [{"ts": ev["ts"][11:19], "src": ev["src_ip"], "dst": f"{ev['dst_ip']}:{ev['port']}", "bytes": f"{ev['bytes']:,}",
             "verdict": f"{ev['attack_type']} ({ev['score']})" if ev["is_threat"] else "normal"}
            for ev in events[-15:]][::-1]
    return widget("DynamicDashboard", f"source-{ip}", title=f"Activity for {ip}",
                   description=f"{len(events)} recent events, {sum(ev['is_threat'] for ev in events)} flagged",
                   layoutType="table",
                   columns=[{"key": "ts", "label": "Time (UTC)"}, {"key": "src", "label": "Source"},
                            {"key": "dst", "label": "Destination"}, {"key": "bytes", "label": "Bytes"},
                            {"key": "verdict", "label": "Verdict"}],
                   rows=rows)
