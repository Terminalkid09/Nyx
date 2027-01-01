import { useState, useEffect, useRef } from 'react'
import { NavLink } from 'react-router-dom'
import { ChevronDown, Search, X } from 'lucide-react'
import { apiClient } from '../../api/client'
import { SessionSwitcher } from './SessionSwitcher'
import { filterNavGroups, navGroups } from './navigation'
import { useShortcuts } from './shortcuts'

export function Sidebar() {
  const [collapsed, setCollapsed] = useState(false)
  const [expandedGroups, setExpandedGroups] = useState<string[]>(navGroups.map((group) => group.name))
  const [badges, setBadges] = useState<Record<string, number>>({})
  const [query, setQuery] = useState('')
  const inputRef = useRef<HTMLInputElement>(null)
  const shortcuts = useShortcuts()

  useEffect(() => {
    const focus = () => {
      setCollapsed(false)
      setTimeout(() => inputRef.current?.focus(), 32)
    }
    window.addEventListener('nyx:focus-nav', focus)
    return () => window.removeEventListener('nyx:focus-nav', focus)
  }, [])

  useEffect(() => {
    const fetchBadges = async () => {
      if (document.hidden) return
      try {
        const r = await apiClient.get('/api/recommendations/stats')
        const total = r.data.total || 0
        setBadges({ recommendations: total })
      } catch {}
    }
    fetchBadges()
    const interval = setInterval(fetchBadges, 30000)
    return () => clearInterval(interval)
  }, [])

  const toggleGroup = (name: string) => {
    setExpandedGroups((prev) =>
      prev.includes(name) ? prev.filter((group) => group !== name) : [...prev, name],
    )
  }

  const searching = query.trim().length > 0
  const visibleGroups = filterNavGroups(navGroups, query)
  const matchCount = visibleGroups.reduce((total, group) => total + group.items.length, 0)

  return (
    <aside
      role="navigation"
      aria-label="Main navigation"
      className={`bg-gray-950 border-r border-gray-800 flex flex-col transition-all duration-200 ${collapsed ? 'w-14' : 'w-56'} shrink-0 overflow-hidden`}
    >
      <div className="p-3 border-b border-gray-800 flex items-center justify-between">
        {!collapsed && (
          <span className="text-sm font-bold text-purple-400 tracking-wider">NYX</span>
        )}
        <button
          onClick={() => setCollapsed(!collapsed)}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          aria-expanded={!collapsed}
          className="p-1 rounded hover:bg-gray-800 text-gray-500 hover:text-gray-300 transition-colors"
        >
          <ChevronDown size={14} className={`transition-transform ${collapsed ? '-rotate-90' : ''}`} aria-hidden="true" />
        </button>
      </div>

      {!collapsed && (
        <div className="p-3 border-b border-gray-800">
          <SessionSwitcher />
        </div>
      )}

      {!collapsed && (
        <div className="px-3 py-2 border-b border-gray-800" role="search">
          <label htmlFor="nav-filter" className="sr-only">
            Filter features
          </label>
          <div className="relative">
            <Search
              size={12}
              className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-gray-600"
              aria-hidden="true"
            />
            <input
              ref={inputRef}
              id="nav-filter"
              data-testid="nav-filter"
              type="text"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Filter features…"
              aria-describedby={searching ? 'nav-filter-count' : undefined}
              className="w-full rounded border border-gray-800 bg-gray-900 py-1 pl-7 pr-7 text-xs text-gray-300 placeholder:text-gray-600 focus:border-purple-700 focus:outline-none"
            />
            {query && (
              <button
                type="button"
                onClick={() => setQuery('')}
                aria-label="Clear navigation filter"
                className="absolute right-1.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-gray-500 hover:bg-gray-800 hover:text-gray-300"
              >
                <X size={12} aria-hidden="true" />
              </button>
            )}
          </div>
          {searching && (
            <p id="nav-filter-count" className="mt-1 text-[10px] text-gray-500" aria-live="polite">
              {matchCount} {matchCount === 1 ? 'match' : 'matches'}
            </p>
          )}
        </div>
      )}

      <nav className="flex-1 overflow-y-auto p-2 space-y-1">
        {visibleGroups.length === 0 ? (
          <p data-testid="nav-empty" role="status" className="px-2 py-4 text-xs text-gray-500">
            No feature matches “{query.trim()}”.
          </p>
        ) : (
          visibleGroups.map((group) => {
            const isExpanded = searching || expandedGroups.includes(group.name)
            return (
              <div key={group.name}>
                {!collapsed && (
                  searching ? (
                    <div className="px-2 py-1.5 text-[10px] text-gray-600">{group.name}</div>
                  ) : (
                    <button
                      onClick={() => toggleGroup(group.name)}
                      aria-expanded={isExpanded}
                      aria-label={`${isExpanded ? 'Collapse' : 'Expand'} ${group.name}`}
                      className="flex w-full items-center gap-1 px-2 py-1.5 text-[10px] text-gray-600 transition-colors hover:text-gray-400"
                    >
                      <ChevronDown
                        size={10}
                        className={`transition-transform ${isExpanded ? '' : '-rotate-90'}`}
                        aria-hidden="true"
                      />
                      {group.name}
                    </button>
                  )
                )}
                {isExpanded &&
                  group.items.map((item) => (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      className={({ isActive }) =>
                        `flex items-center gap-2 px-2 py-1.5 rounded text-xs transition-colors ${
                          collapsed ? 'justify-center px-1' : ''
                        } ${
                          isActive
                            ? 'bg-purple-600/20 text-purple-300 border border-purple-700/30'
                            : 'text-gray-400 hover:text-gray-200 hover:bg-gray-800/50 border border-transparent'
                        }`
                      }
                      title={collapsed ? item.label : undefined}
                    >
                      <item.icon size={14} className="shrink-0" aria-hidden="true" />
                      {!collapsed && <span className="truncate flex-1">{item.label}</span>}
                      {!collapsed && item.badgeKey && (badges[item.badgeKey] || 0) > 0 && (
                        <span className="text-[10px] font-bold px-1.5 py-0.5 rounded-full bg-amber-600/20 text-amber-400 border border-amber-700/30">
                          {badges[item.badgeKey]}
                        </span>
                      )}
                    </NavLink>
                  ))}
              </div>
            )
          })
        )}
      </nav>

      {!collapsed && (
        <div className="flex items-center justify-between border-t border-gray-800 px-3 py-2 text-[10px] text-gray-600">
          <span>Command palette</span>
          <kbd className="rounded border border-gray-700 bg-gray-900 px-1 py-0.5 font-mono text-[9px] text-gray-500">
            {shortcuts.palette.replace(/\+/g, ' ')}
          </kbd>
        </div>
      )}
    </aside>
  )
}
