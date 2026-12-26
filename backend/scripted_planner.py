"""
Keyword planner. Answers when no model is configured, and whenever a model call fails or
its budget is spent.
"""

import random
import time
from collections.abc import Awaitable, Callable

import anomaly_simulator
import qdrant_memory
from models import ContainmentRule, PlannerMessage
from planner_tools import backend_status, live_incidents, live_threat_ips, live_topology, widget_id
from session import current_session


async def _traffic(user_text: str) -> list[PlannerMessage]:
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": "📡 Mounting the live traffic monitor. Telemetry data is streaming in real-time.",
        },
        {
            "type": "widget",
            "action": "mount",
            "component": "LiveTrafficChart",
            "id": widget_id("traffic"),
            "props": {
                "title": "Live Network Traffic",
                "description": "Real-time packet throughput across monitored interfaces",
            },
        },
    ]


async def _topology(user_text: str) -> list[PlannerMessage]:
    topo = live_topology()
    nodes, edges = topo["nodes"], topo["edges"]
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": f"🔍 {topo['summary']} Mounting the threat topology.",
        },
        {
            "type": "widget",
            "action": "mount",
            "component": "ThreatTopology",
            "id": widget_id("topology"),
            "props": {
                "title": "Attack Blast Radius",
                "description": "Node-link visualization of active threat vectors",
                "nodes": nodes,
                "edges": edges,
            },
        },
    ]


async def _overview(user_text: str) -> list[PlannerMessage]:
    return [
        {"type": "chat", "role": "agent", "content": "📊 Current numbers for this session."},
        {
            "type": "widget",
            "action": "mount",
            "component": "DynamicDashboard",
            "id": widget_id("overview"),
            "props": {"title": "Security Overview", "description": "Live values from this session",
                      "layoutType": "cards", "data": backend_status()},
        },
    ]


async def _triage(user_text: str) -> list[PlannerMessage]:
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": "📋 Fetching the current incident triage board.",
        },
        {
            "type": "widget",
            "action": "mount",
            "component": "IncidentTriageBoard",
            "id": widget_id("triage"),
            "props": {
                "title": "Incident Triage Board",
                "description": "Sources with repeated detections in the last 10 minutes",
                "incidents": live_incidents(),
            },
        },
    ]


async def _firewall_rules(user_text: str) -> list[PlannerMessage]:
    anomaly_simulator.expire_containment()
    rows = []
    for i, ip in enumerate(sorted(current_session().blocked_ips)):
        rule = current_session().containment.get(ip) or ContainmentRule(expires=time.time())
        rows.append({
            "id": f"FW-{100+i}",
            "ips": ip,
            "strategy": rule.strategy.upper(),
            "timestamp": f"{max(0.0, rule.expires - time.time()) / 3600:.1f}h left, {rule.scope}",
        })
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": "🔒 These are the containment rules in force for this session.",
        },
        {
            "type": "widget",
            "action": "mount",
            "component": "DynamicDashboard",
            "id": widget_id("rules"),
            "props": {
                "title": "Active Firewall Rules",
                "description": "Rules currently enforced",
                "layoutType": "table",
                "columns": [
                    {"key": "id", "label": "Rule ID"},
                    {"key": "ips", "label": "Isolated IPs"},
                    {"key": "strategy", "label": "Strategy"},
                    {"key": "timestamp", "label": "Status"}
                ],
                "rows": rows
            }
        }
    ]


async def _backend_health(user_text: str) -> list[PlannerMessage]:
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": "🖥️ Status of this backend. It doesn't collect CPU or memory metrics from hosts.",
        },
        {
            "type": "widget",
            "action": "mount",
            "component": "DynamicDashboard",
            "id": widget_id("system"),
            "props": {
                "title": "Backend Status",
                "description": "Live values from this session",
                "layoutType": "cards",
                "data": backend_status(),
            }
        }
    ]


async def _operator_profile(user_text: str) -> list[PlannerMessage]:
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": "📝 Rendering professional profile and security operator resume creator UI...",
        },
        {
            "type": "widget",
            "action": "mount",
            "component": "DynamicDashboard",
            "id": widget_id("resume"),
            "props": {
                "title": "Professional Operator Profile",
                "description": "Dynamic GenUI resume document preview",
                "layoutType": "document",
                "blocks": [
                    {"type": "title", "content": "Alex Mercer - Senior DevSecOps & SOC Architect"},
                    {"type": "section", "content": "Professional Summary"},
                    {"type": "paragraph", "content": "Highly accomplished cybersecurity professional specializing in Stateful AI Ops, real-time telemetry streaming, and reactive dashboard architectures. Proven expertise in building low-latency WebSocket orchestration nodes and integrating vector memory structures for automated threat containment."},
                    {"type": "section", "content": "Technical Proficiencies"},
                    {"type": "keyvalue", "content": {"Languages": "Java, Python, TypeScript, Go", "AI Systems": "OpenAI, Groq Cloud, Qdrant Vector DB, Sentence Embeddings", "Infrastructure": "Kubernetes, Docker, FastAPI, React/Zustand"}},
                    {"type": "section", "content": "Professional Experience"},
                    {"type": "list", "content": [
                        "Lead Security Architect @ Q-Guardian Enterprise: Maintained Conversational SOC operating system, reducing threat mitigation latency to < 1.5 seconds.",
                        "Security Ingestion Engineer @ Defense-AI: Engineered Java-based packet log parse engines parsing millions of concurrent packet strings."
                    ]}
                ]
            }
        }
    ]


async def _saved_cases(user_text: str) -> list[PlannerMessage]:
    latest = await qdrant_memory.run_async(qdrant_memory.get_latest_investigation)
    if latest:
        content = (f"🕵️ Your latest saved case is **{latest['case_id']}** (status **{latest['status']}**).\n\n"
                   f"{latest['hypothesis']}\n\nSay **continue** to reopen it.")
    else:
        content = "No saved cases yet. A case is saved when a source triggers repeated detections; try **Simulate Attack**."
    return [{"type": "chat", "role": "agent", "content": content}]


async def _iam_example(user_text: str) -> list[PlannerMessage]:
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": "🛡️ **Example case, not a live detection.** This backend has no cloud audit feed; workspace **INV-771** shows how an IAM investigation would look.",
        },
        {
            "type": "workspace_mount",
            "workspace": {
                "id": "INV-771",
                "title": "Example: Cloud IAM Privilege Escalation",
                "threatType": "Privilege Escalation",
                "confidence": 92.0,
                "hypothesis": "External actor compromised dev-deployer credentials and is attempting privilege escalation via policy editing.",
                "evidence": [
                    "API Call 'iam:CreatePolicyVersion' triggered from Tor Exit IP 185.220.101.4.",
                    "ML Classification engine score = 0.92."
                ],
                "layout": [
                    {
                        "component": "DynamicDashboard",
                        "id": "iam-audit-log",
                        "props": {
                            "title": "CloudTrail Audit Alert Logs",
                            "description": "Suspicious IAM API activities from Tor network subnet",
                            "layoutType": "table",
                            "columns": [
                                {"key": "api", "label": "API Call"},
                                {"key": "user", "label": "IAM Identity"},
                                {"key": "ip", "label": "Source IP"},
                                {"key": "status", "label": "Status"}
                            ],
                            "rows": [
                                {"api": "CreatePolicyVersion", "user": "dev-deployer", "ip": "185.220.101.4", "status": "AccessDenied"}
                            ]
                        }
                    },
                    {
                        "component": "ThreatTopology",
                        "id": "topology-iam",
                        "props": {
                            "title": "IAM Privilege Blast Radius",
                            "nodes": [
                                {"id": "dev-deployer", "type": "attacker", "label": "dev-deployer (Compromised IAM)", "severity": "high"},
                                {"id": "admin-role", "type": "victim", "label": "Admin Role Target", "severity": "critical"}
                            ],
                            "edges": [
                                {"source": "dev-deployer", "target": "admin-role", "attackType": "AssumeRole", "bandwidth": 1}
                            ]
                        }
                    },
                    {
                        "component": "MitigationAction",
                        "id": "mitigate-iam",
                        "props": {
                            "title": "Cloud Control Panel",
                            "description": "Revoke active keys and sessions for dev-deployer",
                            "threatIps": ["185.220.101.4"],
                            "attackType": "Privilege Escalation",
                            "severity": "high",
                            "blockDurationHours": 24,
                            "scope": "global"
                        }
                    }
                ]
            }
        }
    ]


async def _mitigation(user_text: str) -> list[PlannerMessage]:
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": "🛡️ Preparing mitigation protocols. Please confirm the action below.",
        },
        {
            "type": "widget",
            "action": "mount",
            "component": "MitigationAction",
            "id": widget_id("mitigation"),
            "props": {
                "title": "Mitigation Action Panel",
                "description": "Isolate compromised endpoints",
                "threatIps": live_threat_ips(user_text),
                "attackType": "Active detections",
                "severity": "critical" if live_threat_ips() else "low",
                "blockDurationHours": 24,
                "scope": "global"
            },
        },
    ]


async def _help(user_text: str) -> list[PlannerMessage]:
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": (
                "🛡️ **Q-Guardian OS Capabilities**\n\n"
                "I can mount interactive security widgets directly in this chat:\n\n"
                "• **\"Show live traffic\"** → Real-time packet throughput chart\n"
                "• **\"Analyze threat topology\"** → Attack blast radius visualization\n"
                "• **\"Mitigate the attack\"** → Incident response console\n"
                "• **\"Dashboard summary\"** → Current security posture overview\n\n"
                "All widgets are reactive and update via WebSocket in real-time."
            ),
        },
    ]


async def _joke(user_text: str) -> list[PlannerMessage]:
    jokes = [
        "Why do security analysts sleep with the lights on? Because the malware is afraid of the screen glare! 💻",
        "There are 10 types of people in the world: those who understand binary, and those who don't. 🤖",
        "Why did the hacker get locked out of his house? Because he forgot to configure port forwarding! 🚪",
        "How does a cybersecurity expert make their coffee? They use a secure filter to block all grounds! ☕"
    ]
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": random.choice(jokes),
        }
    ]


async def _weather(user_text: str) -> list[PlannerMessage]:
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": "🌤️ **Security Weather Report:** 100% chance of inbound packet storms, high pressure on port 445 (SMB), and a heavy blanket of encryption threat alerts. Keep your firewall umbrellas ready! ☔",
        }
    ]


async def _greeting(user_text: str) -> list[PlannerMessage]:
    responses = [
        "Hey there! 👋 I'm Q-Guardian, your AI security operations partner. I'm actively monitoring your network telemetry streams right now. What would you like to investigate today?",
        "Hello! 🛡️ Welcome to Q-Guardian OS. I'm your adaptive AI investigation assistant — I can analyze threats, monitor live traffic, compose investigation workspaces, and help you contain incidents in real-time. How can I help?",
        "Hi! 👋 Good to see you. I'm Q-Guardian OS, an intelligent security operations AI. I have real-time access to your network telemetry, threat topology data, and Qdrant vector memory for stateful investigations. What's on your radar?",
        "Hey! 🔒 I'm Q-Guardian, your AI-powered SOC assistant. I'm continuously ingesting and analyzing packet telemetry in the background. Need me to pull up live traffic, investigate a threat, or check on active cases?",
    ]
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": random.choice(responses),
        },
    ]


async def _identity(user_text: str) -> list[PlannerMessage]:
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": (
                "🛡️ I'm **Q-Guardian OS** — an Adaptive AI Investigation Operating System.\n\n"
                "Unlike traditional SIEM dashboards, I don't just show you static panels. I **dynamically compose investigation workspaces** in real-time based on your intent, live telemetry, and investigation state.\n\n"
                "Here's what makes me unique:\n"
                "• **Stateful AI Memory** — I use Qdrant vector database to remember past investigations, operator decisions, and blocked IPs across sessions\n"
                "• **Adaptive Workspaces** — My UI morphs as the investigation evolves. I add, remove, and reconfigure panels based on your conversation\n"
                "• **Real-time Telemetry** — I ingest and classify network packets continuously, with proactive threat detection\n"
                "• **Conversational Interface** — You talk to me naturally and I translate your intent into security operations\n\n"
                "Think of me as a security analyst who never sleeps and has perfect memory. What would you like to explore?"
            ),
        },
    ]


async def _architecture(user_text: str) -> list[PlannerMessage]:
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": (
                "⚙️ Great question! Here's how I work under the hood:\n\n"
                "**1. Conversational Layer** — You send messages via WebSocket to my FastAPI backend. I process your intent using an LLM (Groq/OpenAI) or my built-in reasoning engine.\n\n"
                "**2. Dynamic UI Composition** — Instead of returning text, I emit structured tool calls that mount React components directly in your chat canvas. The workspace literally reshapes around your investigation.\n\n"
                "**3. Stateful Memory** — Every interaction, mitigation, and investigation is embedded into Qdrant vector memory using Gemini embeddings. I can recall past cases and learn from operator decisions.\n\n"
                "**4. Real-time Telemetry** — A background simulator (representing a Java high-speed ingestion pipeline) continuously pushes network events over WebSocket, keeping my charts live.\n\n"
                "**5. Proactive Detection** — When anomaly scores cross thresholds, I automatically compose and mount investigation workspaces without being asked."
            ),
        },
    ]


async def _thanks(user_text: str) -> list[PlannerMessage]:
    responses = [
        "You're welcome! 😊 I'm here whenever you need security insights. Just ask.",
        "Glad I could help! 🛡️ Let me know if you need anything else — I'm monitoring your network around the clock.",
        "Happy to assist! If you want, I can pull up a dashboard summary or check on any active investigations.",
        "Thanks! 🔒 I'll keep watching the telemetry streams. Let me know if anything comes up.",
    ]
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": random.choice(responses),
        },
    ]


async def _fallback(user_text: str) -> list[PlannerMessage]:
    return [
        {
            "type": "chat",
            "role": "agent",
            "content": (
                f"I hear you — you're asking about *\"{user_text}\"*. 🤔\n\n"
                "I'm Q-Guardian OS, your AI security operations partner. While that's a bit outside my core security domain, here's what I can actively help with:\n\n"
                "• **\"Show live traffic\"** — mount a real-time network monitor\n"
                "• **\"Analyze threat topology\"** — visualize attack blast radius\n"
                "• **\"Simulate an attack\"** — trigger a proactive investigation demo\n"
                "• **\"Continue investigation\"** — restore a saved case from memory\n\n"
                "Or just chat with me — I'm happy to discuss security concepts, explain how I work, or help you think through an investigation strategy."
            ),
        },
    ]


# ── Choosing an answer ───────────────────────────────────────────

GREETINGS = ["hi", "hello", "hey", "greetings", "good morning", "good afternoon", "good evening", "sup", "yo", "howdy", "hola"]


def _mentions(*keywords: str) -> Callable[[str], bool]:
    return lambda text: any(keyword in text for keyword in keywords)


def _greets(text: str) -> bool:
    return any(text.strip() == word or text.startswith((word + " ", word + ",", word + "!")) for word in GREETINGS)


# The first match wins, so the order matters: "live attack map" is about traffic. Keywords
# match inside words too, and are compared with the lower-cased message.
INTENTS: list[tuple[Callable[[str], bool], Callable[[str], Awaitable[list[PlannerMessage]]]]] = [
    # First, because these requests usually name the attack or the traffic too.
    (_mentions("block rule", "block rules", "block list", "blocklist", "active blocks"), _firewall_rules),
    (_mentions("mitigate", "block", "isolate", "quarantine", "rate-limit", "rate limit"), _mitigation),
    (_mentions("traffic", "monitor", "live", "stream", "packets", "bandwidth", "network"), _traffic),
    (_mentions("threat", "topology", "blast", "attack", "map", "graph", "radius", "analyze", "analyse"), _topology),
    (_mentions("dashboard", "overview", "status"), _overview),
    (_mentions("triage", "summary", "board", "active threats", "incidents", "list"), _triage),
    (_mentions("rule", "firewall", "blocked"), _firewall_rules),
    (_mentions("process", "system", "load", "cpu"), _backend_health),
    (_mentions("resume", "cv", "profile", "creator"), _operator_profile),
    (_mentions("continue", "saved cases", "case", "investigation"), _saved_cases),
    (_mentions("privilege escalation", "cloud iam", "iam anomaly", "cloud attack"), _iam_example),
    (_mentions("action", "respond"), _mitigation),
    (_mentions("help", "what can", "capabilities"), _help),
    (_mentions("joke", "jokes", "funny"), _joke),
    (_mentions("weather", "forecast", "temperature"), _weather),
    (_greets, _greeting),
    (_mentions("who are you", "what are you", "introduce", "about you", "your name", "tell me about"), _identity),
    (_mentions("how do you work", "how does this work", "architecture", "how are you built", "tech stack"), _architecture),
    (_mentions("thanks", "thank you", "thx", "appreciate", "nice", "cool", "great", "awesome", "good job", "well done"), _thanks),
]


async def scripted_route(user_text: str) -> list[PlannerMessage]:
    """Keyword-based intent matching that simulates LLM tool calling."""
    text = user_text.lower()
    for matches, answer in INTENTS:
        if matches(text):
            return await answer(user_text)
    return await _fallback(user_text)
