/**
 * Browser sandbox: simulated traffic, cases and chat replies, used while no backend
 * answers. It describes only its own simulated state and never claims an action that
 * wasn't taken. No store access here; useWebSocketStore.ts applies the results.
 */

import type { InvestigationWorkspace, TelemetryEvent, WidgetDescriptor } from './types'
import { classifyVerdict } from './verdict'

export const FALSE_POSITIVE_REPLY = "🕵️ **Case closed as a false positive.** This is your verdict; nothing was verified independently."

export function withWidget(layout: WidgetDescriptor[], widget: WidgetDescriptor): WidgetDescriptor[] {
  return [...layout.filter(w => w.id !== widget.id), widget]
}

export function caseSource(ws: InvestigationWorkspace): string {
  for (const w of ws.layout) {
    const ips = (w.props.threatIps ?? w.props.mitigatedIps) as string[] | undefined
    if (ips?.length) return ips[0]
  }
  return SANDBOX_ATTACKER
}

export function sandboxComparison(ws: InvestigationWorkspace, telemetry: TelemetryEvent[]): WidgetDescriptor {
  const source = caseSource(ws)
  const flagged = telemetry.filter(e => e.src_ip === source)
  const others = telemetry.filter(e => e.src_ip !== source)
  const avg = (evs: TelemetryEvent[]) =>
    evs.length ? `${Math.round(evs.reduce((n, e) => n + e.bytes, 0) / evs.length).toLocaleString()} B/event` : 'no events'
  return {
    id: 'comparison-widget',
    component: 'DynamicDashboard',
    props: {
      title: 'Baseline Comparison',
      description: `${source} against all other simulated sources, last ${telemetry.length} events`,
      layoutType: 'cards',
      data: [
        { label: 'Baseline average', value: avg(others) },
        { label: `${source} average`, value: avg(flagged) },
      ],
    },
    mountedAt: Date.now(),
  }
}

export function sandboxReport(ws: InvestigationWorkspace, blockedIps: Set<string>): WidgetDescriptor {
  return {
    id: 'report-widget',
    component: 'DynamicDashboard',
    props: {
      title: 'Executive Incident Report',
      description: 'Generated from the browser sandbox (simulated data)',
      layoutType: 'document',
      blocks: [
        { type: 'title', content: `INCIDENT REPORT: ${ws.id} (SANDBOX)` },
        { type: 'section', content: '1. Overview' },
        { type: 'paragraph', content: ws.hypothesis },
        { type: 'section', content: '2. Evidence' },
        { type: 'list', content: ws.evidence },
        { type: 'section', content: '3. Actions taken' },
        { type: 'paragraph', content: blockedIps.size ? `Contained: ${[...blockedIps].join(', ')}.` : 'No source is contained now.' },
      ],
    },
    mountedAt: Date.now(),
  }
}

export function sandboxFalsePositive(ws: InvestigationWorkspace): InvestigationWorkspace {
  return {
    ...ws,
    title: `Closed as a false positive: ${ws.id}`,
    threatType: 'False Positive',
    status: 'false_positive',
    confidence: 0,
    hypothesis: `The operator judged the activity from ${caseSource(ws)} to be legitimate.`,
    layout: [{
      id: 'traffic-ransomware',
      component: 'LiveTrafficChart',
      props: { title: 'Live traffic', description: 'All simulated sources' },
      mountedAt: Date.now(),
    }],
  }
}

/** Triage entries from the sandbox's own simulated detections. */
export function sandboxIncidents(telemetry: TelemetryEvent[], blockedIps: Set<string>) {
  const bySource = new Map<string, TelemetryEvent[]>()
  telemetry.filter(e => e.is_threat).forEach(e => bySource.set(e.src_ip, [...(bySource.get(e.src_ip) ?? []), e]))
  return [...bySource].filter(([, evs]) => evs.length >= 3).map(([ip, evs]) => {
    const last = evs[evs.length - 1]
    return {
      id: `INC-${ip}`, title: `${last.attack_type} (${evs.length} detections)`, severity: 'critical',
      sourceIp: ip, targetIp: last.dst_ip, timestamp: last.ts, status: blockedIps.has(ip) ? 'isolated' : 'new',
    }
  })
}

export const SANDBOX_ATTACKER = '45.33.12.99'

export const SANDBOX_ALERT = "⚠️ **CRITICAL THREAT INTRUSION DETECTED**\n\nHigh-volume SMB anomalies detected. I have proactively instantiated investigation workspace **INV-412** and mounted the Threat Topology, Traffic Monitor, and Containment panels. Recommended action: Isolate host immediately."

/** The sandbox's scripted ransomware case. */
export function sandboxCase(): InvestigationWorkspace {
  return {
    id: "INV-412",
    title: "Ransomware Lateral Movement Case",
    threatType: "Ransomware",
    confidence: 98.0,
    hypothesis: "Compromised external endpoint (45.33.12.99) is pushing SMB lateral movement anomalies to encrypt network files.",
    evidence: [
      "Unusually high bytes transfer (65,535 bytes) on SMB port 445.",
      "Repeated connections from high-risk external subnet.",
      "Sandbox replay: SMB bulk-transfer signature (rule:smb-bulk-transfer) on simulated events."
    ],
    layout: [
      {
        id: "traffic-ransomware",
        component: "LiveTrafficChart",
        props: {
          title: "Active Traffic Spike (Port 445)",
          description: "SMB traffic from the flagged source"
        },
        mountedAt: Date.now()
      },
      {
        id: "topology-ransomware",
        component: "ThreatTopology",
        props: {
          title: "Ransomware Blast Radius",
          nodes: [
            { id: "45.33.12.99", type: "attacker", label: "45.33.12.99 (Attacker)", severity: "critical" },
            { id: "192.168.1.10", type: "victim", label: "192.168.1.10 (Compromised)", severity: "high" },
            { id: "192.168.1.1", type: "clean", label: "Gateway", severity: "low" }
          ],
          edges: [
            { source: "45.33.12.99", target: "192.168.1.10", attackType: "Ransomware", bandwidth: 65535 }
          ]
        },
        mountedAt: Date.now()
      },
      {
        id: "mitigate-ransomware",
        component: "MitigationAction",
        props: {
          title: "Containment Controls",
          description: "Select isolation scope and execute block rules",
          threatIps: ["45.33.12.99"],
          attackType: "Ransomware",
          severity: "critical",
          blockDurationHours: 48,
          scope: "global"
        },
        mountedAt: Date.now()
      }
    ]
  }
}

export function sandboxContainedCase(ips: string[], strategy: string): InvestigationWorkspace {
  return {
    id: "INV-412",
    title: "Post-Mitigation Monitoring — INV-412",
    threatType: "Ransomware (Neutralized)",
    status: 'neutralized',
    confidence: 0.0,
    hypothesis: `${SANDBOX_ATTACKER} is contained. Watching for simulated traffic to return to baseline.`,
    evidence: [
      `Mitigation strategy '${strategy}' applied to ${ips.length} IPs.`,
      "Attack mode disabled — simulator producing clean traffic only.",
      "Firewall propagation delay: ~5 seconds for full dampening."
    ],
    layout: [
      {
        id: "post-mitigation-traffic",
        component: "LiveTrafficChart",
        props: {
          title: "Post-Mitigation Traffic Monitor",
          description: "Real-time traffic returning to baseline — threats should drop to zero",
          mitigatedIps: ips
        },
        mountedAt: Date.now()
      },
      {
        id: "blocked-threats-summary",
        component: "DynamicDashboard",
        props: {
          title: "Blocked Threats Summary",
          description: "Mitigation action results for case INV-412",
          layoutType: "cards",
          data: [
            { label: "Blocked IPs", value: String(ips.length), trend: "stable" },
            { label: "Strategy", value: strategy.toUpperCase(), trend: "normal" },
            { label: "Status", value: "Neutralized", trend: "stable" },
            { label: "Case ID", value: "INV-412", trend: "normal" }
          ]
        },
        mountedAt: Date.now()
      },
      {
        id: "topology-post-mitigation",
        component: "ThreatTopology",
        props: {
          title: "Network Topology — Post-Mitigation",
          nodes: [
            { id: "45.33.12.99", type: "attacker", label: "45.33.12.99 (BLOCKED)", severity: "low" },
            { id: "192.168.1.10", type: "clean", label: "192.168.1.10 (Recovered)", severity: "low" },
            { id: "192.168.1.1", type: "clean", label: "Gateway", severity: "low" }
          ],
          edges: [
            { source: "45.33.12.99", target: "192.168.1.10", attackType: "Blocked", bandwidth: 0 }
          ]
        },
        mountedAt: Date.now()
      }
    ]
  }
}

/** The case after its containment rule was removed. Matches end_containment() on the backend. */
export function sandboxEndedCase(ws: InvestigationWorkspace): InvestigationWorkspace {
  const source = caseSource(ws)
  const note = `${source} was contained earlier. That rule has ended, so its traffic is analyzed again.`
  return {
    ...ws,
    status: 'containment_ended',
    title: `Containment ended: ${ws.id}`,
    threatType: ws.threatType.replace(' (Neutralized)', ''),
    hypothesis: `${sandboxCase().hypothesis} ${note}`,
    layout: [
      { id: 'ended-traffic', component: 'LiveTrafficChart', mountedAt: Date.now(),
        props: { title: `Traffic from ${source}`, description: 'Simulated traffic since the containment ended' } },
      { id: 'ended-containment', component: 'MitigationAction', mountedAt: Date.now(),
        props: { title: 'Contain again', description: note, threatIps: [source], attackType: 'Ransomware', severity: 'high' } },
    ],
  }
}

// ── Realistic Mock Traffic Generator ─────────────────────────────

const PROTOCOL_PROFILES: Record<string, { weight: number; ports: number[]; byte_range: [number, number]; threat_capable: boolean }> = {
  HTTPS: { weight: 35, ports: [443, 8443],       byte_range: [200, 1500],  threat_capable: false },
  HTTP:  { weight: 20, ports: [80, 8080, 8000],  byte_range: [500, 4000],  threat_capable: true },
  DNS:   { weight: 20, ports: [53],               byte_range: [64, 512],    threat_capable: true },
  TCP:   { weight: 10, ports: [3306, 5432, 6379], byte_range: [100, 2000],  threat_capable: true },
  SSH:   { weight: 5,  ports: [22],               byte_range: [64, 256],    threat_capable: true },
  ICMP:  { weight: 5,  ports: [0],                byte_range: [64, 128],    threat_capable: false },
  UDP:   { weight: 5,  ports: [123, 514, 1194],   byte_range: [64, 1000],   threat_capable: false },
}

const INTERNAL_SUBNETS: [string, number][] = [
  ["192.168.1", 40],
  ["192.168.2", 15],
  ["10.0.1", 20],
  ["10.0.2", 10],
  ["172.16.0", 10],
  ["172.16.5", 5],
]

const EXTERNAL_SUBNETS: [string, number][] = [
  ["104.26.10", 15],
  ["142.250.80", 15],
  ["13.107.42", 10],
  ["151.101.1", 10],
  ["203.0.113", 5],
  ["45.33.32", 5],
]

function randomIp(subnets: [string, number][]) {
  const total = subnets.reduce((s, x) => s + x[1], 0)
  let r = Math.random() * total
  let chosen = subnets[0][0]
  for (const [net, w] of subnets) {
    r -= w
    if (r <= 0) {
      chosen = net
      break
    }
  }
  return `${chosen}.${Math.floor(Math.random() * 254) + 1}`
}

export function generateBaselineEvent(): TelemetryEvent {
  const protos = Object.keys(PROTOCOL_PROFILES)
  const weights = protos.map(p => PROTOCOL_PROFILES[p].weight)
  const total = weights.reduce((s, x) => s + x, 0)
  let r = Math.random() * total
  let proto_name = protos[0]
  for (let i = 0; i < protos.length; i++) {
    r -= weights[i]
    if (r <= 0) {
      proto_name = protos[i]
      break
    }
  }
  const profile = PROTOCOL_PROFILES[proto_name]
  const src_ip = Math.random() < 0.7 ? randomIp(INTERNAL_SUBNETS) : randomIp(EXTERNAL_SUBNETS)
  const dst_ip = Math.random() < 0.7 ? randomIp(EXTERNAL_SUBNETS) : randomIp(INTERNAL_SUBNETS)
  let base_bytes = Math.floor(Math.random() * (profile.byte_range[1] - profile.byte_range[0])) + profile.byte_range[0]
  if (Math.random() < 0.1) {
    base_bytes = Math.floor(base_bytes * (2.0 + Math.random() * 3.0))
  }
  const severities = ["low", "medium", "high", "critical"]
  const sevWeights = [0.70, 0.25, 0.04, 0.01]
  let r2 = Math.random()
  let severity = "low"
  for (let i = 0; i < severities.length; i++) {
    r2 -= sevWeights[i]
    if (r2 <= 0) {
      severity = severities[i]
      break
    }
  }
  const is_threat = (severity === "high" || severity === "critical") && profile.threat_capable && Math.random() < 0.15
  return {
    ts: new Date().toISOString(),
    src_ip,
    dst_ip,
    protocol: proto_name,
    port: profile.ports[Math.floor(Math.random() * profile.ports.length)],
    bytes: base_bytes,
    severity: severity as TelemetryEvent['severity'],
    is_threat,
    attack_type: is_threat ? ["DDoS", "SQLi", "XSS", "BruteForce"][Math.floor(Math.random() * 4)] : null,
    score: is_threat ? Number((0.6 + Math.random() * 0.25).toFixed(3)) : Number((Math.random() * 0.2).toFixed(3)),
  }
}

const dampeningDuration = 5000 // 5 seconds

/** One attack event, tapering off for a few seconds after containment. */
export function generateAttackEvent(blockedIps: Set<string>, mitigationTime: number | null): TelemetryEvent {
  const src_ip = SANDBOX_ATTACKER
  if (blockedIps.has(src_ip)) {
    if (mitigationTime !== null) {
      const elapsed = Date.now() - mitigationTime
      if (elapsed < dampeningDuration) {
        const threat_chance = Math.max(0.0, 1.0 - (elapsed / dampeningDuration))
        if (Math.random() > threat_chance) {
          return generateBaselineEvent()
        }
      } else {
        return generateBaselineEvent()
      }
    } else {
      return generateBaselineEvent()
    }
  }
  return {
    ts: new Date().toISOString(),
    src_ip,
    dst_ip: "192.168.1.10",
    protocol: "TCP",
    port: 445,
    bytes: Math.floor(Math.random() * (65535 - 30000)) + 30000,
    severity: "critical" as const,
    is_threat: true,
    attack_type: "Ransomware",
    score: Number((0.95 + Math.random() * 0.049).toFixed(3)),
  }
}

// ── Chat replies ─────────────────────────────────────────────────

interface SandboxView {
  activeWorkspace: InvestigationWorkspace | null
  telemetryBuffer: TelemetryEvent[]
  blockedIps: Set<string>
}

interface SandboxReply {
  reply: string
  /** A widget to attach to the reply. */
  widget: WidgetDescriptor | null
  /** The changed case, when the message changed it. */
  workspace: InvestigationWorkspace | null
}

function anyKeyword(text: string, list: string[]): boolean {
  return list.some(k => text.includes(k))
}

export function sandboxReply(content: string, view: SandboxView): SandboxReply {
  const text = content.toLowerCase().trim()
  let reply = "Hello! I am Q-Guardian OS. I dynamically compile security dashboards. Try asking me to **'show live network traffic'**, **'analyze the threat topology'**, **'open triage board'**, or **'show firewall rules'**."
  let widget: WidgetDescriptor | null = null
  let workspace: InvestigationWorkspace | null = null

  const greetings = ["hi", "hello", "hey", "greetings", "yo", "sup", "howdy", "hola"]
  const thanks = ["thanks", "thank you", "thx", "appreciate", "nice", "cool", "great", "awesome", "good job", "well done"]

  const isOpen = view.activeWorkspace !== null && (view.activeWorkspace.status ?? 'active') === 'active'
  const verdict = view.activeWorkspace
    ? classifyVerdict(content, view.activeWorkspace.id, caseSource(view.activeWorkspace))
    : classifyVerdict(content)

  if (verdict === 'ask' && isOpen && view.activeWorkspace) {
    reply = `I haven't changed anything yet. Do you want to close **${view.activeWorkspace.id}** as a false positive?`
    widget = {
      id: `verdict-${Date.now()}`,
      component: 'VerdictPrompt',
      props: {
        title: 'Close this case?', description: 'Simulated case', caseId: view.activeWorkspace.id,
        source: caseSource(view.activeWorkspace), statement: content.slice(0, 200),
      },
      mountedAt: Date.now(),
    }
  }
  else if (verdict === 'close') {
    const active = view.activeWorkspace
    if (active?.status === 'false_positive') {
      reply = `Case **${active.id}** is already closed as a false positive.`
    } else if (active) {
      workspace = sandboxFalsePositive(active)
      reply = FALSE_POSITIVE_REPLY
    } else {
      reply = "There is no active case workspace to revise. Use **'Simulate Attack'** to mount a threat workspace first."
    }
  }
  else if (anyKeyword(text, ["joke", "jokes", "funny"])) {
    const jokes = [
      "Why do security analysts sleep with the lights on? Because the malware is afraid of the screen glare! 💻",
      "There are 10 types of people in the world: those who understand binary, and those who don't. 🤖",
      "Why did the hacker get locked out of his house? Because he forgot to configure port forwarding! 🚪",
      "How does a cybersecurity expert make their coffee? They use a secure filter to block all grounds! ☕"
    ]
    reply = jokes[Math.floor(Math.random() * jokes.length)]
  }
  else if (anyKeyword(text, ["weather", "forecast", "temperature"])) {
    reply = "🌤️ **Security Weather Report:** 100% chance of inbound packet storms, high pressure on port 445 (SMB), and a heavy blanket of encryption threat alerts. Keep your firewall umbrellas ready! ☔"
  }
  else if (greetings.some(g => text === g || text.startsWith(g + " ") || text.startsWith(g + ",") || text.startsWith(g + "!"))) {
    reply = "Hello! 🛡️ Welcome to Q-Guardian OS. I'm your adaptive AI investigation assistant. I can analyze threats, monitor live traffic, compose investigation workspaces, and help you contain incidents. Try asking to **'show live network traffic'** or **'simulate attack'** to see me in action!"
  }
  else if (thanks.some(t => text.includes(t))) {
    reply = "You're very welcome! 🔒 I'll keep monitoring your telemetry feeds. Let me know if you need to run any baseline checks or isolate any hosts."
  }
  else if (anyKeyword(text, ["who are you", "what are you", "your name", "about you", "what can you do", "capabilities"])) {
    reply = "🛡️ I'm **Q-Guardian OS** — an Adaptive Investigation Operating System. I don't just show static dashboards; I visually express AI decisions by dynamically composing and evolving your investigation workspace in real-time."
  }
  else if (anyKeyword(text, ["traffic", "monitor", "live", "stream", "packets", "bandwidth", "network"])) {
    reply = "📡 Mounting the live traffic monitor. Telemetry data is streaming in real-time."
    widget = {
      id: `traffic-${Math.floor(Math.random() * 9000) + 1000}`,
      component: "LiveTrafficChart",
      props: {
        title: "Live Network Traffic",
        description: "Real-time packet throughput across monitored interfaces"
      },
      mountedAt: Date.now()
    }
  } 
  else if (anyKeyword(text, ["threat", "topology", "blast", "attack", "map", "graph", "radius", "analyze", "analyse"])) {
    reply = "🔍 Sandbox example: 1 attacker node(s) targeting 1 server. Mounting the threat topology blast radius."
    widget = {
      id: `topology-${Math.floor(Math.random() * 9000) + 1000}`,
      component: "ThreatTopology",
      props: {
        title: "Attack Blast Radius",
        description: "Node-link visualization of active threat vectors",
        nodes: [
          { id: "45.33.12.99", type: "attacker", label: "45.33.12.99 (Attacker)", severity: "critical" },
          { id: "192.168.1.10", type: "victim", label: "192.168.1.10 (Compromised Host)", severity: "high" },
          { id: "192.168.1.1", type: "clean", label: "Gateway", severity: "low" }
        ],
        edges: [
          { source: "45.33.12.99", target: "192.168.1.10", attackType: "Ransomware", bandwidth: 65535 }
        ]
      },
      mountedAt: Date.now()
    }
  }
  else if (anyKeyword(text, ["triage", "summary", "board", "active threats", "incidents", "list"])) {
    reply = "📋 Fetching the current incident triage board."
    widget = {
      id: `triage-${Math.floor(Math.random() * 9000) + 1000}`,
      component: "IncidentTriageBoard",
      props: {
        title: "Incident Triage Board",
        description: "Simulated detections in this browser",
        incidents: sandboxIncidents(view.telemetryBuffer, view.blockedIps)
      },
      mountedAt: Date.now()
    }
  }
  else if (anyKeyword(text, ["rule", "firewall", "blocked", "active blocks"])) {
    reply = "🔒 Querying active firewall rules in local memory..."
    const rows = view.blockedIps.size > 0 
      ? Array.from(view.blockedIps).map((ip, idx) => ({ id: `FW-${100+idx}`, ips: ip, strategy: "BLOCK", timestamp: "Active Ruleset" }))
      : [{ id: "N/A", ips: "No active IP blocks registered in local memory.", strategy: "NONE", timestamp: "N/A" }]

    widget = {
      id: `rules-${Math.floor(Math.random() * 9000) + 1000}`,
      component: "DynamicDashboard",
      props: {
        title: "Active Firewall Rules",
        description: "Currently enforced IP isolations",
        layoutType: "table",
        columns: [
          { key: "id", label: "Rule ID" },
          { key: "ips", label: "Isolated IPs" },
          { key: "strategy", label: "Strategy" },
          { key: "timestamp", label: "Status" }
        ],
        rows
      },
      mountedAt: Date.now()
    }
  }
  else if (anyKeyword(text, ["compare", "comparison", "investigate", "historical"])) {
    const active = view.activeWorkspace
    if (active) {
      workspace = { ...active, layout: withWidget(active.layout, sandboxComparison(active, view.telemetryBuffer)) }
      reply = "📊 Compared the flagged source with the rest of the simulated traffic."
    } else {
      reply = "You can run comparison metrics once an active threat workspace is mounted (try clicking **'Simulate Attack'** first)."
    }
  }
  else if (anyKeyword(text, ["hide graph", "hide topology"])) {
    const active = view.activeWorkspace
    if (active) {
      workspace = { ...active, layout: active.layout.filter(w => w.component !== "ThreatTopology") }
      reply = "👁️ **Workspace layout modified.** Hiding the network topology graph from active canvas."
    } else {
      reply = "No active topology to hide."
    }
  }
  else if (text.includes("report")) {
    const active = view.activeWorkspace
    if (active) {
      workspace = { ...active, layout: withWidget(active.layout, sandboxReport(active, view.blockedIps)) }
      reply = "📝 Report generated from this sandbox case."
    } else {
      reply = "Please initiate an active investigation first before requesting incident reports."
    }
  }

  return { reply, widget, workspace }
}
