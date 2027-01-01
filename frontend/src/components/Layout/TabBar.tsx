import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { X } from 'lucide-react'

// Only a few pinned workspaces plus the routes the operator actually opened.
// The old bar rendered all 36 destinations at once and duplicated the sidebar.
const PINNED = ['/workbench', '/scanner', '/reporter', '/settings']
const MAX_RECENT = 6

const LABELS: Record<string, string> = {
  '/workbench': 'Workbench',
  '/dashboard': 'Dashboard',
  '/scanner': 'Findings',
  '/scanner/custom': 'Custom Checks',
  '/sitemap': 'Site Map',
  '/network': 'Network',
  '/sensors': 'Sensors',
  '/mitm': 'MITM',
  '/remote-interception': 'Remote Interception',
  '/interceptor': 'Interceptor',
  '/match-replace': 'M&R Rules',
  '/reporter': 'Reports',
  '/triage': 'Triage',
  '/settings': 'Settings',
  '/scope': 'Scope',
  '/roe': 'RoE',
  '/crawler': 'Crawler',
  '/content-discovery': 'Discovery',
  '/scan-jobs': 'Scan Jobs',
  '/live-audit': 'Live Audit',
  '/recommendations': 'Recommendations',
  '/projects': 'Projects',
  '/organizer': 'Organizer',
  '/compliance': 'Compliance',
  '/metrics': 'Metrics',
  '/websocket': 'WebSockets',
  '/ws-messages': 'WebSocket Messages',
  '/decoder': 'Decoder',
  '/sequencer': 'Sequencer',
  '/comparer': 'Comparer',
  '/auto-exploit': 'Auto Exploit',
  '/verifier': 'Exploit Verifier',
  '/ab-test': 'A/B Test',
  '/import': 'Import API',
  '/attack-path': 'Attack Path',
  '/auth': 'Auth Tester',
  '/auth-scan': 'Auth Scan',
  '/session': 'Session Handling',
  '/scan-policies': 'Scan Policies',
  '/automations': 'Automations',
  '/inspector': 'Inspector',
  '/search': 'Search',
  '/proxy-config': 'Proxy Config',
  '/scan/new': 'New Scan',
  '/api-inspector': 'API Inspector',
}

/** Never show a raw route path in the workspace bar. */
function tabLabel(path: string): string {
  if (LABELS[path]) return LABELS[path]
  const last = path.split('/').filter(Boolean).pop() || 'Workspace'
  return last.replace(/-/g, ' ').replace(/\b\w/g, (char) => char.toUpperCase())
}

function loadRecent(): string[] {
  try {
    const raw = sessionStorage.getItem('nyx-workspace-tabs')
    const parsed = raw ? JSON.parse(raw) : []
    return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === 'string') : []
  } catch {
    return []
  }
}

export function TabBar() {
  const location = useLocation()
  const navigate = useNavigate()
  const [recent, setRecent] = useState<string[]>(loadRecent)
  const scrollRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const path = location.pathname
    if (!path || path === '/') return
    setRecent((current) => {
      if (PINNED.includes(path)) return current
      const next = [path, ...current.filter((item) => item !== path)].slice(0, MAX_RECENT)
      try {
        sessionStorage.setItem('nyx-workspace-tabs', JSON.stringify(next))
      } catch {
        // Private mode or a locked-down webview: tabs just do not persist.
      }
      return next
    })
  }, [location.pathname])

  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    const onWheel = (event: WheelEvent) => {
      event.preventDefault()
      el.scrollLeft += event.deltaY
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [])

  const close = (path: string) => {
    setRecent((current) => {
      const next = current.filter((item) => item !== path)
      try {
        sessionStorage.setItem('nyx-workspace-tabs', JSON.stringify(next))
      } catch {
        // Ignore storage failures; the in-memory list is still correct.
      }
      return next
    })
    if (location.pathname === path) navigate('/workbench')
  }

  const tabs = [...PINNED, ...recent]

  // The global shortcut layer dispatches these events; keep the tab state in
  // one place instead of teaching the hook about pinned/recent workspaces.
  useEffect(() => {
    const onCycle = (event: Event) => {
      const direction = (event as CustomEvent<{ direction: number }>).detail?.direction || 1
      const current = tabs.indexOf(location.pathname)
      const base = current === -1 ? 0 : current
      const next = (base + direction + tabs.length) % tabs.length
      navigate(tabs[next])
    }
    const onClose = () => close(location.pathname)
    window.addEventListener('nyx:cycle-tab', onCycle)
    window.addEventListener('nyx:close-tab', onClose)
    return () => {
      window.removeEventListener('nyx:cycle-tab', onCycle)
      window.removeEventListener('nyx:close-tab', onClose)
    }
  }, [location.pathname, navigate, tabs, close])

  return (
    <div className="flex items-center bg-gray-900 border-b border-gray-800">
      <nav
        ref={scrollRef}
        className="flex items-stretch h-9 px-2 gap-0 overflow-x-auto overflow-y-hidden scrollbar-hide flex-1"
        style={{ scrollbarWidth: 'none', msOverflowStyle: 'none' }}
        aria-label="Open workspaces"
      >
        {tabs.map((path) => {
          const isActive = location.pathname === path
          const isPinned = PINNED.includes(path)
          return (
            <div
              key={path}
              className={`group flex items-center border-b-2 shrink-0 ${
                isActive ? 'border-purple-500 bg-gray-800/50' : 'border-transparent'
              }`}
            >
              <button
                className={`px-2.5 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                  isActive ? 'text-purple-300' : 'text-gray-400 hover:text-gray-200'
                }`}
                onClick={() => navigate(path)}
              >
                {tabLabel(path)}
              </button>
              {!isPinned && (
                <button
                  className="mr-1 p-0.5 rounded text-gray-600 opacity-0 group-hover:opacity-100 hover:text-red-400 hover:bg-gray-700/50"
                  onClick={() => close(path)}
                  aria-label={`Close ${tabLabel(path)}`}
                >
                  <X className="w-3 h-3" />
                </button>
              )}
            </div>
          )
        })}
      </nav>
    </div>
  )
}
