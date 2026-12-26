/** Shapes shared by the store, the sandbox and the widgets. */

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
  status?: 'active' | 'neutralized' | 'false_positive' | 'containment_ended'
}

export interface AgentMode {
  mode: 'llm' | 'scripted' | 'sandbox'
  provider: string
  reason?: string
  model?: string
}

export interface ActionResult {
  requestId: string
  ok: boolean
  text: string
}

export interface WebSocketState {
  socket: WebSocket | null
  isConnected: boolean
  sessionId: string | null
  messages: ChatMessage[]
  mountedWidgets: WidgetDescriptor[]
  telemetryBuffer: TelemetryEvent[]
  activeWorkspace: InvestigationWorkspace | null
  isTyping: boolean
  blockedIps: Set<string>
  /** Contained in both directions. May keep old entries, so check blockedIps too. */
  quarantinedIps: Set<string>
  isSimulating: boolean
  isMockMode: boolean
  agentMode: AgentMode | null
  /** Outcome of the latest action that carried a requestId, so its widget knows its own result. */
  actionResult: ActionResult | null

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
