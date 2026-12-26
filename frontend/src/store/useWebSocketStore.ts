/**
 * Q-Guardian OS — WebSocket & Sandbox Mock Zustand Store
 *
 * Manages the WebSocket connection, chat messages, mounted widgets,
 * and real-time telemetry buffer. Handles auto-reconnect with
 * exponential backoff, and automatically falls back to a fully interactive
 * client-side Sandbox Mock Mode if the backend is not running (e.g. when hosted).
 */

import { create } from 'zustand'

import { BACKEND_URL, withToken } from './config'
import {
  FALSE_POSITIVE_REPLY, SANDBOX_ALERT, SANDBOX_ATTACKER, generateAttackEvent, generateBaselineEvent, sandboxCase,
  caseSource, sandboxComparison, sandboxContainedCase, sandboxEndedCase, sandboxFalsePositive, sandboxIncidents, sandboxReply, sandboxReport, withWidget,
} from './sandbox'
import type { ChatMessage, InvestigationWorkspace, TelemetryEvent, WebSocketState, WidgetDescriptor } from './types'

export { BACKEND_LABEL } from './config'
export type { ChatMessage, InvestigationWorkspace, TelemetryEvent, WidgetDescriptor } from './types'

const MAX_TELEMETRY_BUFFER = 120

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

// Sandbox bookkeeping
let proactiveTriggered = false
let mitigationTime: number | null = null
const sandboxTimers = new Set<ReturnType<typeof setTimeout>>()

/** A delayed sandbox reply. Cancelled when the live backend takes over, so nothing
 * simulated can appear there. */
function sandboxLater(run: () => void, ms: number) {
  const timer = setTimeout(() => {
    sandboxTimers.delete(timer)
    run()
  }, ms)
  sandboxTimers.add(timer)
}

function cancelSandboxTimers() {
  sandboxTimers.forEach(clearTimeout)
  sandboxTimers.clear()
}

/** The quarantined addresses after a containment rule was applied to these. */
function withStrategy(quarantined: Set<string>, ips: string[], strategy: unknown): Set<string> {
  const next = new Set(quarantined)
  ips.forEach(ip => (strategy === 'quarantine' ? next.add(ip) : next.delete(ip)))
  return next
}

/** Whether a sandbox containment rule drops this attack event. */
function isDropped(event: TelemetryEvent, { blockedIps, quarantinedIps }: Pick<WebSocketState, 'blockedIps' | 'quarantinedIps'>) {
  return Boolean(event.is_threat) && (blockedIps.has(event.src_ip)
    || (blockedIps.has(event.dst_ip) && quarantinedIps.has(event.dst_ip)))
}

function generateId(): string {
  return Math.random().toString(36).substring(2, 10)
}

/** Backend layouts carry no mount time; React keys and animations use it. */
function mountLayout(layout: Partial<WidgetDescriptor>[] | undefined): WidgetDescriptor[] {
  return (layout ?? []).map(w => ({
    id: w.id || generateId(), component: w.component ?? '', props: w.props ?? {}, mountedAt: Date.now(),
  }))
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
        const att = generateAttackEvent(state.blockedIps, mitigationTime)
        events.push(att)
        const count = Math.floor(Math.random() * 2) + 1
        for (let i = 0; i < count; i++) {
          events.push(generateBaselineEvent())
        }

        // Proactive workspace mount on first threat event
        if (!proactiveTriggered && att.is_threat && !isDropped(att, state)) {
          proactiveTriggered = true
          
          sandboxLater(() => {
            const currentWorkspace = sandboxCase()

            const alertMsg: ChatMessage = {
              id: generateId(),
              type: 'chat',
              role: 'agent',
              content: SANDBOX_ALERT,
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

      const filtered = events.filter(e => !isDropped(e, state))
      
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
    cancelSandboxTimers()
    // Drop simulated state so it isn't mixed with live telemetry.
    set({
      isTyping: false,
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
    quarantinedIps: new Set<string>(),
    isSimulating: false,
    isMockMode: false,
    agentMode: null,
    actionResult: null,

    connect: (url?: string) => {
      if (get().isMockMode) return // Already in mock sandbox mode!

      const wsUrl = url || BACKEND_URL
      const existing = get().socket
      if (existing && existing.readyState === WebSocket.OPEN) return

      try {
        const ws = new WebSocket(withToken(wsUrl))

        ws.onopen = () => {
          if (get().socket !== ws) return ws.close() // replaced by a newer connection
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
                const widgets = mountLayout(ws.layout)
                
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
                const layout = mountLayout(ws?.layout)
                set({
                  blockedIps: new Set<string>(data.blockedIps || []),
                  quarantinedIps: new Set<string>(data.quarantinedIps || []),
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
                  ...(data.requestId ? { actionResult: { requestId: data.requestId, ok: false, text: data.content || '' } } : {}),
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
                  quarantinedIps: withStrategy(state.quarantinedIps, mitigatedIps, data.strategy),
                  telemetryBuffer: cleanedBuffer,
                  ...(data.requestId ? { actionResult: { requestId: data.requestId, ok: true, text: '' } } : {}),
                })
                break
              }

              case 'simulation_started': {
                set({ isSimulating: true })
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
          // A replaced connection must not switch off the current one or the sandbox.
          if (get().socket !== ws) return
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
      cancelSandboxTimers()
      if (reconnectTimer) {
        clearTimeout(reconnectTimer)
        reconnectTimer = null
      }
      if (mockTelemetryTimer) {
        clearInterval(mockTelemetryTimer)
        mockTelemetryTimer = null
      }
      const ws = get().socket
      set({ socket: null, isConnected: false, isMockMode: false, agentMode: null })
      if (ws) ws.close()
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
      sandboxLater(() => {
        const { reply, widget, workspace } = sandboxReply(content, get())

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
        } else if (workspace) {
          set({
            activeWorkspace: workspace,
            mountedWidgets: workspace.layout,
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
        const active = get().activeWorkspace
        const ended = active?.status === 'neutralized' && !nextBlocked.has(caseSource(active)) ? sandboxEndedCase(active) : null
        set({ blockedIps: nextBlocked, ...(ended ? { activeWorkspace: ended, mountedWidgets: ended.layout } : {}) })

        // Broadcast confirmation
        sandboxLater(() => {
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
      else if (action === 'close_false_positive') {
        const active = get().activeWorkspace
        if (!active || active.id !== payload.caseId) return
        const revised = sandboxFalsePositive(active)
        set({
          activeWorkspace: revised,
          mountedWidgets: revised.layout,
          messages: [...get().messages, { id: generateId(), type: 'chat', role: 'agent', content: FALSE_POSITIVE_REPLY, timestamp: Date.now() }],
        })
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
        
        const attackerContained = ips.includes(SANDBOX_ATTACKER)
        if (attackerContained) mitigationTime = Date.now()

        // Flush threat telemetry from blocked IPs so chart drops immediately
        const cleanedBuffer = get().telemetryBuffer.filter(
          (evt: TelemetryEvent) => !(evt.is_threat && nextBlocked.has(evt.src_ip))
        )

        set({
          ...(attackerContained ? { isSimulating: false } : {}),
          blockedIps: nextBlocked,
          quarantinedIps: withStrategy(get().quarantinedIps, ips, strategy),
          telemetryBuffer: cleanedBuffer,
          ...(payload.requestId ? { actionResult: { requestId: String(payload.requestId), ok: true, text: '' } } : {}),
        })

        // Send confirmation chat message
        sandboxLater(() => {
          // The rule may have been removed since.
          const blocked = get().blockedIps
          if (!ips.some(ip => blocked.has(ip))) return
          // As on the backend, a case closes only when its own source is contained.
          const active = get().activeWorkspace
          const isOpen = active !== null && (active.status ?? 'active') === 'active'
          // A case whose rule ended can be contained again.
          const closesCase = active !== null && active.status !== 'false_positive' && ips.includes(caseSource(active)) && blocked.has(caseSource(active))
          const outcome = closesCase ? `\n\nCase **${active.id}** is marked as neutralized.`
            : isOpen ? `\n\n⚠️ Case **${active.id}** is still open: its attacker \`${caseSource(active)}\` is not contained.` : ''
          const confirmMsg: ChatMessage = {
            id: generateId(),
            type: 'chat',
            role: 'agent',
            content: `✅ **Containment applied in the sandbox**\n\n**Strategy:** ${strategy.toUpperCase()}\n**IPs:** ${ips.join(', ')}${outcome}`,
            timestamp: Date.now()
          }

          const contained = closesCase ? sandboxContainedCase(ips, strategy) : null
          set({
            messages: [...get().messages, confirmMsg],
            ...(contained ? { activeWorkspace: contained, mountedWidgets: contained.layout } : {}),
          })
        }, 1500)
      }
      else if (action === 'clear_memory') {
        cancelSandboxTimers()
        proactiveTriggered = false
        mitigationTime = null
        set({
          messages: [],
          isTyping: false,
          mountedWidgets: [],
          activeWorkspace: null,
          blockedIps: new Set<string>(),
          isSimulating: false,
          telemetryBuffer: []
        })
      }
    },

    dismissWidget: (widgetId: string) => {
      const { mountedWidgets, socket, isMockMode, activeWorkspace } = get()
      set({
        // The backend keeps its own copy of the case; the sandbox has only this one.
        ...(isMockMode && activeWorkspace
          ? { activeWorkspace: { ...activeWorkspace, layout: activeWorkspace.layout.filter(w => w.id !== widgetId) } } : {}),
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
      // The sandbox alerts once per simulation, so a dismissed case stays dismissed.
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
          
          const currentWorkspace = sandboxCase()

          const alertMsg: ChatMessage = {
            id: generateId(),
            type: 'chat',
            role: 'agent',
            content: SANDBOX_ALERT,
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
            id: active ? 'triage-board' : `triage-${generateId()}`,
            component: "IncidentTriageBoard",
            props: {
              title: "Incident Triage Board",
              description: "Simulated detections in this browser",
              incidents: sandboxIncidents(state.telemetryBuffer, state.blockedIps)
            },
            mountedAt: Date.now()
          }

          // The case stays open: the later steps work on it.
          const layout = active ? withWidget(active.layout, triageWidget) : [triageWidget]
          set({
            activeWorkspace: active && { ...active, layout },
            mountedWidgets: layout,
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
            ips: [SANDBOX_ATTACKER],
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
