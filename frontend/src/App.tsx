/**
 * Q-Guardian OS — Root Application Component
 */

import { useEffect, useState } from 'react'
import { useWebSocketStore } from './store/useWebSocketStore'
import { Menu } from 'lucide-react'
import Sidebar from './components/Sidebar'
import ChatCanvas from './components/ChatCanvas'
import InvestigationBanner from './components/InvestigationBanner'
import WidgetRenderer from './components/WidgetRenderer'

export default function App() {
  const connect = useWebSocketStore(s => s.connect)
  const activeWorkspace = useWebSocketStore(s => s.activeWorkspace)
  const mountedWidgets = useWebSocketStore(s => s.mountedWidgets)

  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    return (localStorage.getItem('qgos-theme') as 'dark' | 'light') || 'dark'
  })

  const [sidebarOpen, setSidebarOpen] = useState(false)

  const toggleTheme = () => {
    setTheme(t => {
      const next = t === 'dark' ? 'light' : 'dark'
      localStorage.setItem('qgos-theme', next)
      return next
    })
  }

  useEffect(() => {
    connect()
    return () => {
      // cleanup handled by store
    }
  }, [connect])

  return (
    <div className={`flex h-dvh w-full bg-void overflow-hidden ${theme === 'light' ? 'light-mode' : ''}`}>
      <Sidebar theme={theme} toggleTheme={toggleTheme} open={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <main className="flex-1 flex flex-col min-w-0">
        <div className="lg:hidden shrink-0 flex items-center gap-2 px-2 border-b border-border bg-abyss">
          <button
            onClick={() => setSidebarOpen(true)}
            aria-label="Open menu"
            aria-expanded={sidebarOpen}
            aria-controls="sidebar"
            className="w-11 h-11 flex items-center justify-center text-text-muted hover:text-cyan cursor-pointer"
          >
            <Menu className="w-5 h-5" />
          </button>
          <span className="text-sm font-bold text-text">Q-Guardian OS</span>
        </div>
        {activeWorkspace ? (
          <div className="flex-1 min-h-0 w-full flex flex-col lg:grid lg:grid-cols-12 lg:grid-rows-1">
            {/* Left Column: Chat Conversation Canvas */}
            <div className="h-2/5 shrink-0 border-b border-border lg:col-span-4 lg:h-full lg:border-b-0 lg:border-r flex flex-col min-w-0 min-h-0">
              <ChatCanvas />
            </div>

            {/* Right Column: Dynamic Investigation Workspace */}
            <div className="flex-1 min-h-0 lg:col-span-8 flex flex-col p-3 lg:p-6 space-y-6 overflow-y-auto lg:h-full bg-abyss/45 custom-scrollbar">
              <InvestigationBanner />
              
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
                {mountedWidgets.filter(w => w.component !== 'VerdictPrompt').map(widget => (
                  <div key={widget.id} className="widget-enter">
                    <WidgetRenderer descriptor={widget} />
                  </div>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <div className="flex-1 flex flex-col min-w-0 min-h-0">
            <ChatCanvas />
          </div>
        )}
      </main>
    </div>
  )
}
