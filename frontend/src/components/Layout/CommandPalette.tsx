import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search } from 'lucide-react'

interface Command {
  label: string
  hint: string
  group: string
  run: () => void
}

export function CommandPalette() {
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)

  const commands = useMemo<Command[]>(() => {
    const go = (path: string) => () => {
      navigate(path)
      setOpen(false)
      setQuery('')
    }
    return [
      { label: 'Workbench history', hint: 'All proxy and active-tool records', group: 'Workbench', run: go('/workbench?tool=history') },
      { label: 'Proxy capture', hint: 'Live traffic and intercept', group: 'Workbench', run: go('/workbench?tool=traffic') },
      { label: 'Repeater', hint: 'Edit and resend a request', group: 'Workbench', run: go('/workbench?tool=repeater') },
      { label: 'Intruder', hint: 'Payload positions and attacks', group: 'Workbench', run: go('/workbench?tool=intruder') },
      { label: 'Scanner', hint: 'Active checks and evidence', group: 'Workbench', run: go('/workbench?tool=scanner') },
      { label: 'Browser', hint: 'Docked proxy-aware browser', group: 'Workbench', run: go('/workbench?tool=browser') },
      { label: 'Dashboard', hint: 'Engagement overview', group: 'Navigate', run: go('/dashboard') },
      { label: 'Findings', hint: 'Passive and active findings', group: 'Navigate', run: go('/scanner') },
      { label: 'Site Map', hint: 'Hosts and paths from history', group: 'Navigate', run: go('/sitemap') },
      { label: 'Network', hint: 'Packets, MITM and diagnostics', group: 'Navigate', run: go('/network') },
      { label: 'Triage', hint: 'Group and retest findings', group: 'Navigate', run: go('/triage') },
      { label: 'Reports', hint: 'Generate and export', group: 'Navigate', run: go('/reporter') },
      { label: 'Rules of Engagement', hint: 'Scope and signed profiles', group: 'Settings', run: go('/roe') },
      { label: 'Settings', hint: 'Stealth, proxy and storage', group: 'Settings', run: go('/settings') },
    ]
  }, [navigate])

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    if (!needle) return commands
    return commands.filter((command) =>
      `${command.label} ${command.hint} ${command.group}`.toLowerCase().includes(needle),
    )
  }, [commands, query])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setOpen((value) => !value)
        setActive(0)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  useEffect(() => {
    if (open) {
      setActive(0)
      setTimeout(() => inputRef.current?.focus(), 0)
    }
  }, [open])

  if (!open) return null

  return (
    <div
      className="fixed inset-0 z-[9998] bg-black/50 flex items-start justify-center pt-[12vh]"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) setOpen(false)
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        className="w-full max-w-xl bg-gray-900 border border-gray-700 rounded-lg shadow-2xl overflow-hidden"
      >
        <div className="flex items-center gap-2 px-3 py-2 border-b border-gray-800">
          <Search className="w-4 h-4 text-gray-500" />
          <input
            ref={inputRef}
            className="flex-1 bg-transparent text-sm text-gray-200 outline-none"
            placeholder="Search routes and actions…"
            value={query}
            onChange={(event) => { setQuery(event.target.value); setActive(0) }}
            onKeyDown={(event) => {
              if (event.key === 'Escape') setOpen(false)
              if (event.key === 'ArrowDown') {
                event.preventDefault()
                setActive((value) => Math.min(filtered.length - 1, value + 1))
              }
              if (event.key === 'ArrowUp') {
                event.preventDefault()
                setActive((value) => Math.max(0, value - 1))
              }
              if (event.key === 'Enter' && filtered[active]) {
                event.preventDefault()
                filtered[active].run()
              }
            }}
          />
          <span className="text-[10px] text-gray-600 font-mono">Esc</span>
        </div>
        <div className="max-h-80 overflow-y-auto py-1">
          {filtered.length === 0 && (
            <div className="px-3 py-6 text-center text-xs text-gray-500">No matching command.</div>
          )}
          {filtered.map((command, index) => (
            <button
              key={`${command.group}-${command.label}`}
              className={`w-full flex items-center gap-3 px-3 py-1.5 text-left ${
                index === active ? 'bg-purple-600/20' : 'hover:bg-gray-800/60'
              }`}
              onMouseEnter={() => setActive(index)}
              onClick={command.run}
            >
              <span className="text-[9px] uppercase tracking-wide text-gray-600 w-16 shrink-0">{command.group}</span>
              <span className="text-xs text-gray-200 flex-1">{command.label}</span>
              <span className="text-[10px] text-gray-500 truncate max-w-48">{command.hint}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  )
}
