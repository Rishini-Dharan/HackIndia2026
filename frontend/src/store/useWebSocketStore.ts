/**
 * Q-Guardian OS — WebSocket & Sandbox Mock Zustand Store
 *
 * Manages the WebSocket connection, chat messages, mounted widgets,
 * and real-time telemetry buffer. Handles auto-reconnect with
 * exponential backoff, and automatically falls back to a fully interactive
 * client-side Sandbox Mock Mode if the backend is not running (e.g. when hosted).
 */

import { create } from 'zustand'

// ── Types ────────────────────────────────────────────────────────

export interface ChatMessage {
  id: string
  type: 'chat'
  role: 'user' | 'agent'
  content: string
  timestamp: number
  widgets?: WidgetDescriptor[]
}

export interface WidgetDescriptor {
  id: string
  component: string
  props: Record<string, unknown>
  mountedAt: number
}

export interface TelemetryEvent {
  ts: string
  src_ip: string
  dst_ip: string
  protocol: string
  port: number
  bytes: number
  severity: 'low' | 'medium' | 'high' | 'critical'
  is_threat: boolean
  attack_type: string | null
  score: number
}

export interface InvestigationWorkspace {
  id: string
  title: string
  threatType: string
  confidence: number
  hypothesis: string
  evidence: string[]
  layout: WidgetDescriptor[]
  /** Set by whoever owns the case; the banner shows it instead of guessing from chat text. */
  status?: 'active' | 'neutralized' | 'false_positive'
}

interface WebSocketState {
  socket: WebSocket | null
  isConnected: boolean
  sessionId: string | null
  messages: ChatMessage[]
  mountedWidgets: WidgetDescriptor[]
  telemetryBuffer: TelemetryEvent[]
  activeWorkspace: InvestigationWorkspace | null
  isTyping: boolean
  blockedIps: Set<string>
  isSimulating: boolean
  isMockMode: boolean
  agentMode: AgentMode | null
  /** Latest rejected action, so a waiting widget can stop waiting. */
  actionError: { id: string; text: string } | null

  connect: (url?: string) => void
  disconnect: () => void
  sendMessage: (content: string) => void
  sendAction: (payload: Record<string, unknown>) => void
  dismissWidget: (widgetId: string) => void
  /** Empties the chat only. */
  clearMessages: () => void
  /** Takes the open case off screen; the saved copy stays. */
  dismissCase: () => void
  /** Permanently deletes saved cases and containment rules. */
  deleteSavedData: () => void
  triggerDemoStage: (stage: string) => void
}

export interface AgentMode {
  mode: 'llm' | 'scripted' | 'sandbox'
  provider: string
  reason?: string
  model?: string
}

// ── Constants ────────────────────────────────────────────────────

const MAX_TELEMETRY_BUFFER = 120
const MAX_RECONNECT_DELAY = 10000
export const BACKEND_URL: string = import.meta.env.VITE_WS_URL || 'ws://localhost:8000/ws/chat'

/** Host shown in the UI; falls back to the raw value if VITE_WS_URL is not a full URL. */
export const BACKEND_LABEL: string = (() => {
  try {
    return new URL(BACKEND_URL).host || BACKEND_URL
  } catch {
    return BACKEND_URL
  }
})()

/** Stable per-browser id, so each visitor gets a private backend session that
 *  survives reloads. Falls back to a per-page id if storage is unavailable. */
function getClientId(): string {
  const fresh = () => (crypto.randomUUID?.() ?? `${Date.now()}-${Math.random()}`).replace(/[^A-Za-z0-9-]/g, '')
  try {
    let id = localStorage.getItem('qg-client-id')
    if (!id || !/^[A-Za-z0-9-]{8,64}$/.test(id)) {
      id = fresh()
      localStorage.setItem('qg-client-id', id)
    }
    return id
  } catch {
    return fresh()
  }
}
const CLIENT_ID = getClientId()

/** Adds the visitor's client id and the optional token. A token in a public bundle
 *  is visible to anyone, so it only protects private deployments. */
function withToken(url: string): string {
  const params = new URLSearchParams({ client: CLIENT_ID })
  const token = import.meta.env.VITE_WS_TOKEN
  if (token) params.set('token', token)
  return `${url}${url.includes('?') ? '&' : '?'}${params}`
}

// While in sandbox mode, keep probing the backend so a sleeping free-tier host
// (Render spins down when idle) takes over as soon as it wakes.
const PROBE_FAST_MS = 10_000
const PROBE_SLOW_MS = 60_000
const PROBE_FAST_ATTEMPTS = 18 // ~3 minutes of fast probing, then once a minute
let backendProbeTimer: ReturnType<typeof setTimeout> | null = null
let probeAttempts = 0

let reconnectAttempts = 0
let reconnectTimer: ReturnType<typeof setTimeout> | null = null
let mockTelemetryTimer: ReturnType<typeof setInterval> | null = null

// ── Sandbox panels ───────────────────────────────────────────────
// Shared by the sandbox chat and the walkthrough. They describe the sandbox's own
// simulated state and never claim an action that wasn't taken.

const FALSE_POSITIVE_REPLY = "🕵️ **Case closed as a false positive.** This is your verdict; nothing was verified independently."

/** A statement or an order. Questions, denials and the word "admin" don't close a case. */
function isFalsePositiveVerdict(text: string): boolean {
  if (!/\bfalse[ -](positive|alarm)\b|\b(is|was|it'?s|that'?s|as) (a |an )?legitimate\b/i.test(text)) return false
  if (/\b(not|isn'?t|wasn'?t|never|don'?t|doubt)\b/i.test(text)) return false
  return /\b(mark|close|dismiss|resolve|classify|treat|flag)\b/i.test(text)
    || !/^\s*(is|was|are|do|does|did|how|what|why|could|should|would)\b|\?\s*$/i.test(text)
}

function withWidget(layout: WidgetDescriptor[], widget: WidgetDescriptor): WidgetDescriptor[] {
  return [...layout.filter(w => w.id !== widget.id), widget]
}

function caseSource(ws: InvestigationWorkspace): string {
  for (const w of ws.layout) {
    const ips = (w.props.threatIps ?? w.props.mitigatedIps) as string[] | undefined
    if (ips?.length) return ips[0]
  }
  return SANDBOX_ATTACKER
}

function sandboxComparison(ws: InvestigationWorkspace, telemetry: TelemetryEvent[]): WidgetDescriptor {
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

function sandboxReport(ws: InvestigationWorkspace, blockedIps: Set<string>): WidgetDescriptor {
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
        { type: 'paragraph', content: blockedIps.size ? `Contained: ${[...blockedIps].join(', ')}.` : 'No containment action has been taken.' },
      ],
    },
    mountedAt: Date.now(),
  }
}

function sandboxFalsePositive(ws: InvestigationWorkspace): InvestigationWorkspace {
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
function sandboxIncidents(telemetry: TelemetryEvent[], blockedIps: Set<string>) {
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

const SANDBOX_ATTACKER = '45.33.12.99'

function generateId(): string {
  return Math.random().toString(36).substring(2, 10)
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

const INTERNAL_SUBNETS = [
  ["192.168.1", 40],
  ["192.168.2", 15],
  ["10.0.1", 20],
  ["10.0.2", 10],
  ["172.16.0", 10],
  ["172.16.5", 5],
]

const EXTERNAL_SUBNETS = [
  ["104.26.10", 15],
  ["142.250.80", 15],
  ["13.107.42", 10],
  ["151.101.1", 10],
  ["203.0.113", 5],
  ["45.33.32", 5],
]

function randomIp(subnets: any[]) {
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

function generateBaselineEvent() {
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
    severity: severity as any,
    is_threat,
    attack_type: is_threat ? ["DDoS", "SQLi", "XSS", "BruteForce"][Math.floor(Math.random() * 4)] : null,
    score: is_threat ? Number((0.6 + Math.random() * 0.25).toFixed(3)) : Number((Math.random() * 0.2).toFixed(3)),
  }
}

let proactiveTriggered = false
let mitigationTime: number | null = null
const dampeningDuration = 5000 // 5 seconds

function generateAttackEvent(blockedIps: Set<string>) {
  const src_ip = "45.33.12.99"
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

// ── Store ────────────────────────────────────────────────────────

export const useWebSocketStore = create<WebSocketState>((set, get) => {
  
  // Start local mock interval for telemetry events
  function startMockTelemetryLoop() {
    if (mockTelemetryTimer) clearInterval(mockTelemetryTimer)
    mockTelemetryTimer = setInterval(() => {
      const state = get()
      if (!state.isMockMode) return

      let events: TelemetryEvent[] = []
      if (state.isSimulating) {
        // Attack Mode: 1 attack event + 1-2 baseline events
        const att = generateAttackEvent(state.blockedIps)
        events.push(att)
        const count = Math.floor(Math.random() * 2) + 1
        for (let i = 0; i < count; i++) {
          events.push(generateBaselineEvent())
        }

        // Proactive workspace mount on first threat event
        if (!proactiveTriggered && att.is_threat && !state.blockedIps.has(att.src_ip)) {
          proactiveTriggered = true
          
          setTimeout(() => {
            const currentWorkspace: InvestigationWorkspace = {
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

            const alertMsg: ChatMessage = {
              id: generateId(),
              type: 'chat',
              role: 'agent',
              content: "⚠️ **CRITICAL THREAT INTRUSION DETECTED**\n\nHigh-volume SMB anomalies detected. I have proactively instantiated investigation workspace **INV-412** and mounted the Threat Topology, Traffic Monitor, and Containment panels. Recommended action: Isolate host immediately.",
              timestamp: Date.now(),
              widgets: currentWorkspace.layout
            }

            set({
              activeWorkspace: currentWorkspace,
              mountedWidgets: currentWorkspace.layout,
              messages: [...get().messages, alertMsg]
            })
          }, 800)
        }
      } else {
        // Normal Mode: 2-4 baseline events
        const count = Math.floor(Math.random() * 3) + 2
        for (let i = 0; i < count; i++) {
          events.push(generateBaselineEvent())
        }
      }

      // Filter events from blocked IPs
      const filtered = events.filter(e => !(e.is_threat && state.blockedIps.has(e.src_ip)))
      
      const newBuf = [...state.telemetryBuffer, ...filtered]
      if (newBuf.length > MAX_TELEMETRY_BUFFER) {
        newBuf.splice(0, newBuf.length - MAX_TELEMETRY_BUFFER)
      }
      set({ telemetryBuffer: newBuf })
    }, 500)
  }

  function startLocalMockMode() {
    console.log('[WS] Falling back to browser Sandbox Mode')
    if (reconnectTimer) clearTimeout(reconnectTimer)
    
    set({
      isMockMode: true,
      // Drop live state so simulated data is never mixed with it. The backend sends the
      // open case and containment rules again when it is reachable.
      isSimulating: false,
      activeWorkspace: null,
      mountedWidgets: [],
      telemetryBuffer: [],
      blockedIps: new Set<string>(),
      isTyping: false,
      agentMode: { mode: 'sandbox', provider: 'browser', reason: 'Backend unreachable: telemetry and agent replies are simulated in the browser.' },
      isConnected: true, // Show connected indicator for sandbox
      socket: null
    })

    const sandboxMsg: ChatMessage = {
      id: generateId(),
      type: 'chat',
      role: 'agent',
      content: "🤖 **Local Sandbox Activated**\n\nI couldn't reach the Q-Guardian backend at `" + BACKEND_URL + "` yet. The hosted backend sleeps when idle and can take up to a minute to wake; **I'll keep trying and switch to it automatically.**\n\nMeanwhile, this is a **client-side simulator** in your browser.\n\nYou can click **'Simulate Attack'** in the sidebar, watch telemetry stream, interact with me in chat (try asking to *'show live traffic'*, *'open triage board'*, *'show firewall rules'*), and execute the **Mitigation containment** rules!",
      timestamp: Date.now()
    }

    set({ messages: [...get().messages, sandboxMsg] })
    startMockTelemetryLoop()
    probeAttempts = 0
    scheduleBackendProbe()
  }

  function scheduleBackendProbe() {
    if (backendProbeTimer) clearTimeout(backendProbeTimer)
    const delay = probeAttempts < PROBE_FAST_ATTEMPTS ? PROBE_FAST_MS : PROBE_SLOW_MS
    backendProbeTimer = setTimeout(probeBackend, delay)
  }

  function probeBackend() {
    if (!get().isMockMode) return
    probeAttempts++
    let probe: WebSocket
    try {
      probe = new WebSocket(withToken(BACKEND_URL))
    } catch {
      scheduleBackendProbe()
      return
    }
    let opened = false
    probe.onopen = () => {
      opened = true
      probe.close()
      switchToLiveBackend()
    }
    probe.onclose = () => {
      if (!opened) scheduleBackendProbe()
    }
  }

  function switchToLiveBackend() {
    if (backendProbeTimer) clearTimeout(backendProbeTimer)
    backendProbeTimer = null
    if (mockTelemetryTimer) {
      clearInterval(mockTelemetryTimer)
      mockTelemetryTimer = null
    }
    // Drop simulated state so it isn't mixed with live telemetry.
    set({
      isMockMode: false,
      isSimulating: false,
      activeWorkspace: null,
      mountedWidgets: [],
      telemetryBuffer: [],
      blockedIps: new Set<string>(),
      messages: [...get().messages, {
        id: generateId(),
        type: 'chat',
        role: 'agent',
        content: '🟢 **Live backend is up.** Switched from the browser sandbox to the real backend; telemetry and replies are live from here on.',
        timestamp: Date.now(),
      }],
    })
    get().connect()
  }

  return {
    socket: null,
    isConnected: false,
    sessionId: null,
    messages: [],
    mountedWidgets: [],
    telemetryBuffer: [],
    activeWorkspace: null,
    isTyping: false,
    blockedIps: new Set<string>(),
    isSimulating: false,
    isMockMode: false,
    agentMode: null,
    actionError: null,

    connect: (url?: string) => {
      if (get().isMockMode) return // Already in mock sandbox mode!

      const wsUrl = url || BACKEND_URL
      const existing = get().socket
      if (existing && existing.readyState === WebSocket.OPEN) return

      try {
        const ws = new WebSocket(withToken(wsUrl))

        ws.onopen = () => {
          console.log('[WS] Connected')
          reconnectAttempts = 0
          set({ socket: ws, isConnected: true, isMockMode: false })
          if (mockTelemetryTimer) {
            clearInterval(mockTelemetryTimer)
            mockTelemetryTimer = null
          }
        }

        ws.onmessage = (event) => {
          try {
            const data = JSON.parse(event.data)
            const state = get()

            switch (data.type) {
              case 'agent_mode': {
                set({ agentMode: { mode: data.mode, provider: data.provider, reason: data.reason, model: data.model } })
                break
              }

              case 'chat': {
                const msg: ChatMessage = {
                  id: generateId(),
                  type: 'chat',
                  role: data.role || 'agent',
                  content: data.content || '',
                  timestamp: Date.now(),
                }
                set({ messages: [...state.messages, msg], isTyping: false })
                break
              }

              case 'widget': {
                if (data.action === 'mount') {
                  const widget: WidgetDescriptor = {
                    id: data.id || generateId(),
                    component: data.component,
                    props: data.props || {},
                    mountedAt: Date.now(),
                  }

                  const msgs = [...state.messages]
                  const lastAgentIdx = msgs.findLastIndex((m: ChatMessage) => m.role === 'agent')
                  const lastUserIdx = msgs.findLastIndex((m: ChatMessage) => m.role === 'user')

                  // Attach to the agent's reply to the latest question. If the planner sent
                  // only a tool call (no text), there is no such reply yet, so start one;
                  // otherwise the widget would land on an older message above the question.
                  if (lastAgentIdx > lastUserIdx) {
                    const lastMsg = { ...msgs[lastAgentIdx] }
                    lastMsg.widgets = [...(lastMsg.widgets || []), widget]
                    msgs[lastAgentIdx] = lastMsg
                  } else {
                    msgs.push({
                      id: generateId(),
                      type: 'chat',
                      role: 'agent',
                      content: '',
                      widgets: [widget],
                      timestamp: Date.now(),
                    })
                  }

                  set({
                    messages: msgs,
                    mountedWidgets: [...state.mountedWidgets, widget],
                    isTyping: false,
                  })
                } else if (data.action === 'unmount') {
                  set({
                    mountedWidgets: state.mountedWidgets.filter(w => w.id !== data.id),
                    messages: withoutWidget(state.messages, data.id),
                  })
                }
                break
              }

              case 'workspace_mount': {
                const ws = data.workspace as InvestigationWorkspace
                const widgets: WidgetDescriptor[] = (ws.layout || []).map((w: any) => ({
                  id: w.id || generateId(),
                  component: w.component,
                  props: w.props || {},
                  mountedAt: Date.now()
                }))
                
                set({
                  activeWorkspace: {
                    ...ws,
                    layout: widgets
                  },
                  mountedWidgets: widgets,
                  isTyping: false
                })
                break
              }

              case 'session_state': {
                const ws = data.workspace as InvestigationWorkspace | null
                const layout = (ws?.layout || []).map((w: any) => ({
                  id: w.id || generateId(), component: w.component, props: w.props || {}, mountedAt: Date.now()
                }))
                set({
                  blockedIps: new Set<string>(data.blockedIps || []),
                  isSimulating: Boolean(data.isSimulating),
                  ...(ws ? { activeWorkspace: { ...ws, layout }, mountedWidgets: layout } : {}),
                })
                break
              }

              case 'mitigation_removed': {
                const remaining = new Set(state.blockedIps)
                ;((data.ips || []) as string[]).forEach(ip => remaining.delete(ip))
                set({ blockedIps: remaining })
                break
              }

              case 'action_error': {
                const id = generateId()
                set({
                  messages: [...state.messages, { id, type: 'chat', role: 'agent', content: data.content || '', timestamp: Date.now() }],
                  actionError: { id, text: data.content || '' },
                  isTyping: false,
                })
                break
              }

              case 'session_cleared': {
                set({ activeWorkspace: null, mountedWidgets: [], blockedIps: new Set<string>(), isSimulating: false, telemetryBuffer: [] })
                break
              }

              case 'workspace_unmount': {
                set({
                  activeWorkspace: null,
                  mountedWidgets: []
                })
                break
              }

              case 'telemetry': {
                const event = data.data as TelemetryEvent
                const buf = [...state.telemetryBuffer, event]
                if (buf.length > MAX_TELEMETRY_BUFFER) {
                  buf.splice(0, buf.length - MAX_TELEMETRY_BUFFER)
                }
                set({ telemetryBuffer: buf })
                break
              }

              case 'mitigation_applied': {
                const newBlocked = new Set(state.blockedIps)
                const mitigatedIps: string[] = data.blockedIps || []
                mitigatedIps.forEach((ip: string) => newBlocked.add(ip))

                const cleanedBuffer = state.telemetryBuffer.filter(
                  (evt: TelemetryEvent) => !(evt.is_threat && newBlocked.has(evt.src_ip))
                )

                set({
                  blockedIps: newBlocked,
                  telemetryBuffer: cleanedBuffer,
                })
                break
              }

              case 'simulation_stopped': {
                set({ isSimulating: false })
                break
              }
            }
          } catch (e) {
            console.error('[WS] Parse error:', e)
          }
        }

        ws.onclose = () => {
          console.log('[WS] Disconnected')
          set({ socket: null, isConnected: false, agentMode: null })

          if (get().isMockMode) return

          // Fallback to local sandbox mock mode immediately on first connection failure
          startLocalMockMode()
        }

        ws.onerror = (err) => {
          console.error('[WS] Error:', err)
        }

        set({ socket: ws })
      } catch (e) {
        console.error('[WS] Exception connecting:', e)
        if (!get().isMockMode) {
          startLocalMockMode()
        }
      }
    },

    disconnect: () => {
      if (reconnectTimer) {
        clearTimeout(reconnectTimer)
        reconnectTimer = null
      }
      if (mockTelemetryTimer) {
        clearInterval(mockTelemetryTimer)
        mockTelemetryTimer = null
      }
      const ws = get().socket
      if (ws) ws.close()
      set({ socket: null, isConnected: false, isMockMode: false, agentMode: null })
    },

    sendMessage: (content: string) => {
      const { socket, messages, isMockMode } = get()
      
      const userMsg: ChatMessage = {
        id: generateId(),
        type: 'chat',
        role: 'user',
        content,
        timestamp: Date.now(),
      }
      set({ messages: [...messages, userMsg], isTyping: true })

      if (!isMockMode && socket && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ type: 'chat', content }))
        return
      }

      // Emulate Chat response in local mock mode
      setTimeout(() => {
        const s = content.toLowerCase().trim()
        let reply = "Hello! I am Q-Guardian OS. I dynamically compile security dashboards. Try asking me to **'show live network traffic'**, **'analyze the threat topology'**, **'open triage board'**, or **'show firewall rules'**."
        let widget: WidgetDescriptor | null = null
        let newWorkspaceLayout: WidgetDescriptor[] | null = null

        const greetings = ["hi", "hello", "hey", "greetings", "yo", "sup", "howdy", "hola"]
        const thanks = ["thanks", "thank you", "thx", "appreciate", "nice", "cool", "great", "awesome", "good job", "well done"]

        if (anyKeyword(s, ["joke", "jokes", "funny"])) {
          const jokes = [
            "Why do security analysts sleep with the lights on? Because the malware is afraid of the screen glare! 💻",
            "There are 10 types of people in the world: those who understand binary, and those who don't. 🤖",
            "Why did the hacker get locked out of his house? Because he forgot to configure port forwarding! 🚪",
            "How does a cybersecurity expert make their coffee? They use a secure filter to block all grounds! ☕"
          ]
          reply = jokes[Math.floor(Math.random() * jokes.length)]
        }
        else if (anyKeyword(s, ["weather", "forecast", "temperature"])) {
          reply = "🌤️ **Security Weather Report:** 100% chance of inbound packet storms, high pressure on port 445 (SMB), and a heavy blanket of encryption threat alerts. Keep your firewall umbrellas ready! ☔"
        }
        else if (greetings.some(g => s === g || s.startsWith(g + " ") || s.startsWith(g + ",") || s.startsWith(g + "!"))) {
          reply = "Hello! 🛡️ Welcome to Q-Guardian OS. I'm your adaptive AI investigation assistant. I can analyze threats, monitor live traffic, compose investigation workspaces, and help you contain incidents. Try asking to **'show live network traffic'** or **'simulate attack'** to see me in action!"
        }
        else if (thanks.some(t => s.includes(t))) {
          reply = "You're very welcome! 🔒 I'll keep monitoring your telemetry feeds. Let me know if you need to run any baseline checks or isolate any hosts."
        }
        else if (anyKeyword(s, ["who are you", "what are you", "your name", "about you", "what can you do", "capabilities"])) {
          reply = "🛡️ I'm **Q-Guardian OS** — an Adaptive Investigation Operating System. I don't just show static dashboards; I visually express AI decisions by dynamically composing and evolving your investigation workspace in real-time."
        }
        else if (anyKeyword(s, ["traffic", "monitor", "live", "stream", "packets", "bandwidth", "network"])) {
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
        else if (anyKeyword(s, ["threat", "topology", "blast", "attack", "map", "graph", "radius", "analyze", "analyse"])) {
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
        else if (anyKeyword(s, ["triage", "summary", "board", "active threats", "incidents", "list"])) {
          reply = "📋 Fetching the current incident triage board."
          widget = {
            id: `triage-${Math.floor(Math.random() * 9000) + 1000}`,
            component: "IncidentTriageBoard",
            props: {
              title: "Incident Triage Board",
              description: "Simulated detections in this browser",
              incidents: sandboxIncidents(get().telemetryBuffer, get().blockedIps)
            },
            mountedAt: Date.now()
          }
        }
        else if (anyKeyword(s, ["rule", "firewall", "blocked", "active blocks"])) {
          reply = "🔒 Querying active firewall rules in local memory..."
          const rows = get().blockedIps.size > 0 
            ? Array.from(get().blockedIps).map((ip, idx) => ({ id: `FW-${100+idx}`, ips: ip, strategy: "BLOCK", timestamp: "Active Ruleset" }))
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
        else if (anyKeyword(s, ["compare", "comparison", "investigate", "historical"])) {
          const active = get().activeWorkspace
          if (active) {
            newWorkspaceLayout = withWidget(active.layout, sandboxComparison(active, get().telemetryBuffer))
            reply = "📊 Compared the flagged source with the rest of the simulated traffic."
          } else {
            reply = "You can run comparison metrics once an active threat workspace is mounted (try clicking **'Simulate Attack'** first)."
          }
        }
        else if (isFalsePositiveVerdict(s)) {
          const active = get().activeWorkspace
          if (active) {
            const revised = sandboxFalsePositive(active)
            set({ activeWorkspace: revised, mountedWidgets: revised.layout })
            reply = FALSE_POSITIVE_REPLY
          } else {
            reply = "There is no active case workspace to revise. Use **'Simulate Attack'** to mount a threat workspace first."
          }
        }
        else if (anyKeyword(s, ["hide graph", "hide topology"])) {
          const active = get().activeWorkspace
          if (active) {
            const filtered = active.layout.filter(w => w.component !== "ThreatTopology")
            set({
              activeWorkspace: { ...active, layout: filtered },
              mountedWidgets: filtered
            })
            reply = "👁️ **Workspace layout modified.** Hiding the network topology graph from active canvas."
          } else {
            reply = "No active topology to hide."
          }
        }
        else if (s.includes("report")) {
          const active = get().activeWorkspace
          if (active) {
            newWorkspaceLayout = withWidget(active.layout, sandboxReport(active, get().blockedIps))
            reply = "📝 Report generated from this sandbox case."
          } else {
            reply = "Please initiate an active investigation first before requesting incident reports."
          }
        }

        const agentMsg: ChatMessage = {
          id: generateId(),
          type: 'chat',
          role: 'agent',
          content: reply,
          timestamp: Date.now()
        }

        if (widget) {
          agentMsg.widgets = [widget]
          set({
            messages: [...get().messages, agentMsg],
            mountedWidgets: [...get().mountedWidgets, widget],
            isTyping: false
          })
        } else if (newWorkspaceLayout) {
          const active = get().activeWorkspace!
          set({
            activeWorkspace: { ...active, layout: newWorkspaceLayout },
            mountedWidgets: newWorkspaceLayout,
            messages: [...get().messages, agentMsg],
            isTyping: false
          })
        } else {
          set({
            messages: [...get().messages, agentMsg],
            isTyping: false
          })
        }
      }, 600)
    },

    sendAction: (payload: Record<string, unknown>) => {
      const { socket, isMockMode } = get()

      // A menu shortcut for something the operator could have typed.
      if (payload.action === 'chat_command') {
        get().sendMessage((payload.command as string) || '')
        return
      }

      if (!isMockMode && socket && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ type: 'action', payload }))
        return
      }

      // Emulate Actions in local mock sandbox
      const action = payload.action as string
      if (action === 'simulate_attack') {
        // The sandbox has a single attacker, so a new run starts with it unblocked.
        const unblocked = new Set(get().blockedIps)
        unblocked.delete(SANDBOX_ATTACKER)
        set({ isSimulating: true, blockedIps: unblocked })
        // Proactive trigger reset
        proactiveTriggered = false
        mitigationTime = null
      } 
      else if (action === 'stop_simulation') {
        set({ isSimulating: false })
      } 
      else if (action === 'unblock_ip') {
        const ips = (payload.ips as string[]) || []
        const nextBlocked = new Set(get().blockedIps)
        ips.forEach(ip => nextBlocked.delete(ip))
        set({ blockedIps: nextBlocked })
        
        // Broadcast confirmation
        setTimeout(() => {
          const unblockMsg: ChatMessage = {
            id: generateId(),
            type: 'chat',
            role: 'agent',
            content: `🔓 **Firewall Rule Removed**\n\n**IPs Restored:** ${ips.join(', ')}\n**Status:** Firewall rule updated. Traffic from this source is no longer blocked. Network state returning to standard monitoring.`,
            timestamp: Date.now()
          }
          set({ messages: [...get().messages, unblockMsg] })
        }, 600)
      }
      else if (action === 'incident_isolated') {
        get().sendAction({ action: 'isolate_ip', ips: [String(payload.incidentId).replace(/^INC-/, '')], strategy: 'block' })
      }
      else if (action === 'isolate_ip') {
        const ips = (payload.ips as string[]) || []
        if (ips.length === 0) return
        const strategy = (payload.strategy as string) || "block"
        const nextBlocked = new Set(get().blockedIps)
        ips.forEach(ip => nextBlocked.add(ip))
        
        mitigationTime = Date.now()
        
        // Flush threat telemetry from blocked IPs so chart drops immediately
        const cleanedBuffer = get().telemetryBuffer.filter(
          (evt: TelemetryEvent) => !(evt.is_threat && nextBlocked.has(evt.src_ip))
        )

        set({
          isSimulating: false,
          blockedIps: nextBlocked,
          telemetryBuffer: cleanedBuffer
        })

        // Send confirmation chat message
        setTimeout(() => {
          const confirmMsg: ChatMessage = {
            id: generateId(),
            type: 'chat',
            role: 'agent',
            content: `✅ **Mitigation Executed**\n\n**Strategy:** ${strategy.toUpperCase()}\n**IPs Isolated:** ${ips.join(', ')}\n**Status:** All firewall rules applied successfully.\n\nTraffic from these sources has been blocked. I have logged this containment status into local memory and marked case **INV-412** as neutralized.\n\n🔄 Recomposing workspace to post-mitigation monitoring view...`,
            timestamp: Date.now()
          }

          // Recompose workspace to post-mitigation dashboard layout
          const postMitigationWorkspace: InvestigationWorkspace = {
            id: "INV-412",
            title: "Post-Mitigation Monitoring — INV-412",
            threatType: "Ransomware (Neutralized)",
            status: 'neutralized',
            confidence: 0.0,
            hypothesis: "Threat neutralized. Blocked attacker IPs and transitioning to baseline monitoring.",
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

          set({
            messages: [...get().messages, confirmMsg],
            activeWorkspace: postMitigationWorkspace,
            mountedWidgets: postMitigationWorkspace.layout
          })
        }, 1500)
      }
      else if (action === 'clear_memory') {
        proactiveTriggered = false
        mitigationTime = null
        set({
          messages: [],
          mountedWidgets: [],
          activeWorkspace: null,
          blockedIps: new Set<string>(),
          isSimulating: false,
          telemetryBuffer: []
        })
      }
    },

    dismissWidget: (widgetId: string) => {
      const { mountedWidgets, socket, isMockMode } = get()
      set({
        mountedWidgets: mountedWidgets.filter(w => w.id !== widgetId),
        messages: withoutWidget(get().messages, widgetId),
      })

      if (!isMockMode && socket && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({
          type: 'action',
          payload: { action: 'dismiss_widget', id: widgetId },
        }))
      }
    },

    clearMessages: () => {
      const { activeWorkspace, mountedWidgets } = get()
      set({ messages: [], isTyping: false, mountedWidgets: activeWorkspace ? mountedWidgets : [] })
    },

    dismissCase: () => {
      proactiveTriggered = false
      set({ activeWorkspace: null, mountedWidgets: [] })
      if (!get().isMockMode) get().sendAction({ action: 'dismiss_case' })
    },

    deleteSavedData: () => {
      set({ messages: [] })
      get().sendAction({ action: 'clear_memory' })
    },

    triggerDemoStage: (stage: string) => {
      const state = get()

      // With a live backend the walkthrough drives the real pipeline.
      if (!state.isMockMode) {
        if (!state.isConnected) return
        const threatIps = state.activeWorkspace?.layout.find(w => w.component === 'MitigationAction')?.props.threatIps
        switch (stage) {
          case 'attack':
            set({ isSimulating: true })
            return state.sendAction({ action: 'simulate_attack' })
          case 'triage': return state.sendMessage('Open the incident triage board')
          case 'comparison': return state.sendMessage('Compare with the baseline')
          case 'block': return state.sendAction({ action: 'isolate_ip', ips: threatIps ?? [], strategy: 'block' })
          case 'false_positive': return state.sendMessage('This is a false positive')
          case 'report': return state.sendMessage('Generate incident report')
        }
        return
      }

      const active = state.activeWorkspace
      const exchange = (question: string, answer: string): ChatMessage[] => [
        ...state.messages,
        { id: generateId(), type: 'chat', role: 'user', content: question, timestamp: Date.now() },
        { id: generateId(), type: 'chat', role: 'agent', content: answer, timestamp: Date.now() },
      ]
      const needCase = (question: string) =>
        set({ messages: exchange(question, "There is no open case yet. Run step 1, **Trigger Attack**, first.") })

      switch (stage) {
        case 'attack': {
          set({
            isSimulating: true,
            blockedIps: new Set(),
            telemetryBuffer: []
          })
          proactiveTriggered = true
          mitigationTime = null
          
          const currentWorkspace: InvestigationWorkspace = {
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

          const alertMsg: ChatMessage = {
            id: generateId(),
            type: 'chat',
            role: 'agent',
            content: "⚠️ **CRITICAL THREAT INTRUSION DETECTED**\n\nHigh-volume SMB anomalies detected. I have proactively instantiated investigation workspace **INV-412** and mounted the Threat Topology, Traffic Monitor, and Containment panels. Recommended action: Isolate host immediately.",
            timestamp: Date.now(),
            widgets: currentWorkspace.layout
          }

          set({
            activeWorkspace: currentWorkspace,
            mountedWidgets: currentWorkspace.layout,
            messages: [
              ...state.messages, 
              { id: generateId(), type: 'chat', role: 'user', content: 'Simulate threat intrusion', timestamp: Date.now() }, 
              alertMsg
            ]
          })
          break
        }
        case 'triage': {
          const triageWidget = {
            id: `triage-${Math.floor(Math.random() * 9000) + 1000}`,
            component: "IncidentTriageBoard",
            props: {
              title: "Incident Triage Board",
              description: "Simulated detections in this browser",
              incidents: sandboxIncidents(state.telemetryBuffer, state.blockedIps)
            },
            mountedAt: Date.now()
          }

          set({
            activeWorkspace: null,
            mountedWidgets: [triageWidget],
            messages: [
              ...state.messages,
              { id: generateId(), type: 'chat', role: 'user', content: 'Open incident triage board', timestamp: Date.now() },
              { id: generateId(), type: 'chat', role: 'agent', content: '📋 Fetching the current incident triage board.', timestamp: Date.now(), widgets: [triageWidget] }
            ]
          })
          break
        }
        case 'comparison': {
          if (!active) return needCase('Compare baseline metrics')
          const layout = withWidget(active.layout, sandboxComparison(active, state.telemetryBuffer))
          set({
            activeWorkspace: { ...active, layout },
            mountedWidgets: layout,
            messages: exchange('Compare baseline metrics', "📊 Compared the flagged source with the rest of the simulated traffic."),
          })
          break
        }
        case 'block': {
          // Trigger block action directly
          state.sendAction({
            action: 'isolate_ip',
            ips: ['45.33.12.99'],
            strategy: 'block'
          })
          break
        }
        case 'false_positive': {
          if (!active) return needCase('This is a false positive')
          const revised = sandboxFalsePositive(active)
          set({ activeWorkspace: revised, mountedWidgets: revised.layout, messages: exchange('This is a false positive', FALSE_POSITIVE_REPLY) })
          break
        }
        case 'report': {
          if (!active) return needCase('Generate incident report')
          const layout = withWidget(active.layout, sandboxReport(active, state.blockedIps))
          set({
            activeWorkspace: { ...active, layout },
            mountedWidgets: layout,
            messages: exchange('Generate incident report', "📝 Report generated from this sandbox case."),
          })
          break
        }
      }
    },
  }
})

/** Remove a closed widget from the message it is attached to. */
function withoutWidget(messages: ChatMessage[], widgetId: string): ChatMessage[] {
  return messages.map(m => m.widgets?.some(w => w.id === widgetId)
    ? { ...m, widgets: m.widgets.filter(w => w.id !== widgetId) }
    : m)
}

function anyKeyword(text: string, list: string[]): boolean {
  return list.some(k => text.indexOf(k) !== -1)
}
