/** Asks the operator to confirm an unclear false-positive verdict. Nothing changes until they do. */

import { useWebSocketStore } from '../../store/useWebSocketStore'

export default function VerdictPrompt({ props }: { props: Record<string, unknown> }) {
  const caseId = String(props.caseId ?? '')
  const activeWorkspace = useWebSocketStore(s => s.activeWorkspace)
  const sendAction = useWebSocketStore(s => s.sendAction)
  // Read from the case itself, so the button never outlives the case it is about.
  const isOpen = activeWorkspace?.id === caseId && (activeWorkspace.status ?? 'active') === 'active'

  if (!isOpen) return <p className="text-xs text-text-muted">Case {caseId} is no longer open.</p>

  return (
    <div className="space-y-3">
      <p className="text-xs text-text-muted">
        You wrote: “{String(props.statement ?? '')}”. Closing pauses alerts from {String(props.source ?? 'this source')} for{' '}
        {String(props.pauseMinutes ?? 10)} minutes. To keep the case open, do nothing.
      </p>
      <button
        onClick={() => sendAction({ action: 'close_false_positive', caseId, statement: props.statement })}
        className="w-full px-4 py-2.5 rounded-xl text-sm font-semibold border border-cyan/40 bg-cyan/10 text-cyan hover:bg-cyan/20 transition-colors cursor-pointer"
      >
        Close case as a false positive
      </button>
    </div>
  )
}
