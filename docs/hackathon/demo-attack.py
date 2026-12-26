#!/usr/bin/env python3
"""
Q-Guardian OS — Demo Attack Script

Connects to the WebSocket backend and simulates a judge's demo flow:
  1. Opens the chat.
  2. Requests live traffic monitoring.
  3. Simulates an attack and counts the detections.
  4. Requests the threat topology.
  5. Requests mitigation controls.

Exits with an error if a requested widget never appears.

Usage:
    python demo-attack.py [--url ws://localhost:8000/ws/chat] [--flood-duration 10]

Needs Python 3.10+ and the `websockets` package.
"""

import asyncio
import json
import sys
import time

# ── Configuration ────────────────────────────────────────────────
WS_URL = "ws://localhost:8000/ws/chat"
FLOOD_DURATION = 10  # seconds of simulated attack
REPLY_SECONDS = 6  # how long to wait for the answer to each request

for i, arg in enumerate(sys.argv):
    if arg == "--url" and i + 1 < len(sys.argv):
        WS_URL = sys.argv[i + 1]
    if arg == "--flood-duration" and i + 1 < len(sys.argv):
        FLOOD_DURATION = int(sys.argv[i + 1])


def color(text: str, code: str) -> str:
    """ANSI color wrapper."""
    colors = {
        "cyan": "\033[96m",
        "green": "\033[92m",
        "yellow": "\033[93m",
        "red": "\033[91m",
        "magenta": "\033[95m",
        "dim": "\033[90m",
        "bold": "\033[1m",
        "reset": "\033[0m",
    }
    return f"{colors.get(code, '')}{text}{colors['reset']}"


def print_banner():
    banner = r"""
    ╔══════════════════════════════════════════════════╗
    ║         🛡️  Q-GUARDIAN OS  DEMO ATTACK           ║
    ║         Stateful AI Agent Demo Script            ║
    ╚══════════════════════════════════════════════════╝
    """
    print(color(banner, "cyan"))


async def run_demo():
    """Main demo sequence."""
    print_banner()

    try:
        import websockets
    except ImportError:
        print(color("ERROR: 'websockets' package required. Install with:", "red"))
        print(color("  pip install websockets", "yellow"))
        sys.exit(1)

    print(color(f"[1/5] Connecting to {WS_URL}...", "cyan"))

    async with websockets.connect(WS_URL) as ws:
        print(color("[1/5] ✅ Connected!", "green"))

        async def read_for(seconds: float, show: bool = True) -> list[dict]:
            """Every message that arrives in this time. Telemetry never pauses, so waiting
            for a quiet moment would wait forever."""
            messages = []
            deadline = time.monotonic() + seconds
            while (left := deadline - time.monotonic()) > 0:
                try:
                    data = json.loads(await asyncio.wait_for(ws.recv(), timeout=left))
                except asyncio.TimeoutError:
                    break
                messages.append(data)
                if show and data.get("type") == "chat":
                    print(color(f"  [{data.get('role', '?').upper()}] {data.get('content', '')[:120]}", "dim"))
                elif show and data.get("type") == "widget":
                    print(color(f"  [WIDGET] {data.get('action', '?').upper()} → {data.get('component', '?')}", "magenta"))
            return messages

        missing: list[str] = []

        async def ask(step: int, text: str, component: str) -> None:
            print(color(f"\n[{step}/5] Sending: '{text}'...", "cyan"))
            await ws.send(json.dumps({"type": "chat", "content": text}))
            replies = await read_for(REPLY_SECONDS)
            mounted = next((m for m in replies if m.get("type") == "widget" and m.get("component") == component), None)
            if mounted:
                print(color(f"[{step}/5] ✅ {component} mounted (id: {mounted.get('id', '?')})", "green"))
            else:
                missing.append(component)
                print(color(f"[{step}/5] ⚠️  {component} was not mounted within {REPLY_SECONDS}s", "yellow"))

        await read_for(2)  # welcome message
        await ask(2, "Show me live network traffic", "LiveTrafficChart")

        # ── Step 3: Simulated attack ─────────────────────────────
        print(color(f"\n[3/5] Simulating an attack for {FLOOD_DURATION}s...", "cyan"))
        await ws.send(json.dumps({"type": "action", "payload": {"action": "simulate_attack"}}))
        events = [m["data"] for m in await read_for(FLOOD_DURATION, show=False) if m.get("type") == "telemetry"]
        threats = sum(bool(event.get("is_threat")) for event in events)
        print(color(f"[3/5] Received {len(events)} telemetry events, {threats} flagged as threats.", "green"))

        # These need an attacker, so they come after the attack.
        await ask(4, "Analyze the threat topology", "ThreatTopology")
        await ask(5, "Mitigate the DDoS attack immediately", "MitigationAction")
        await ws.send(json.dumps({"type": "action", "payload": {"action": "stop_simulation"}}))

        print(color("\n" + "═" * 52, "cyan"))
        if missing:
            print(color(f"  DEMO FINISHED WITH PROBLEMS: no {', '.join(missing)}", "red"))
            sys.exit(1)
        print(color("  🛡️  DEMO COMPLETE — every widget mounted", "bold"))
        print(color("  Open http://localhost:5173 to try it in the browser.\n", "dim"))


if __name__ == "__main__":
    asyncio.run(run_demo())
