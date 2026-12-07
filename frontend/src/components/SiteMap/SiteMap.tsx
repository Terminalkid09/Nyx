import { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  ChevronDown,
  ChevronRight,
  Copy,
  ExternalLink,
  Globe,
  Loader2,
  RefreshCw,
  Search,
  AlertTriangle,
} from 'lucide-react'
import { apiClient } from '../../api/client'
import { useSessionStore } from '../../store/useSessionStore'

interface PathNode {
  path: string
  hits: number
  methods: string[]
  statuses: number[]
  last_seen: string | null
}

interface HostNode {
  host: string
  hits: number
  paths: PathNode[]
}

interface SiteMapData {
  hosts: HostNode[]
  total_hosts: number
  total_paths: number
  truncated: boolean
}

const statusColor = (status: number) => {
  if (status >= 500) return 'text-red-400 bg-red-500/10 border-red-500/30'
  if (status >= 400) return 'text-amber-400 bg-amber-500/10 border-amber-500/30'
  if (status >= 300) return 'text-sky-400 bg-sky-500/10 border-sky-500/30'
  if (status >= 200) return 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30'
  return 'text-gray-400 bg-gray-500/10 border-gray-500/30'
}

const methodColor = (method: string) => {
  switch (method) {
    case 'GET': return 'text-sky-300'
    case 'POST': return 'text-emerald-300'
    case 'PUT': return 'text-amber-300'
    case 'PATCH': return 'text-violet-300'
    case 'DELETE': return 'text-red-300'
    default: return 'text-gray-300'
  }
}

export function SiteMap() {
  const navigate = useNavigate()
  const activeSessionId = useSessionStore((s) => s.activeSessionId)
  const [data, setData] = useState<SiteMapData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [filter, setFilter] = useState('')
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set())
  const [copied, setCopied] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const params: Record<string, string | number> = { limit: 2000 }
      if (activeSessionId) params.session_id = activeSessionId
      const response = await apiClient.get<SiteMapData>('/api/workbench/sitemap', { params })
      setData(response.data)
    } catch (err: any) {
      const timedOut = err?.code === 'ECONNABORTED'
      setError(
        timedOut
          ? 'The site map request timed out. The backend may still be indexing a large capture — retry in a moment.'
          : err?.response?.data?.detail || err?.message || 'Could not load the site map.',
      )
      setData(null)
    } finally {
      setLoading(false)
    }
  }, [activeSessionId])

  useEffect(() => {
    load()
  }, [load])

  const hosts = useMemo(() => {
    if (!data) return []
    const needle = filter.trim().toLowerCase()
    if (!needle) return data.hosts
    return data.hosts
      .map((host) => ({
        ...host,
        paths: host.paths.filter(
          (path) =>
            host.host.toLowerCase().includes(needle) ||
            path.path.toLowerCase().includes(needle) ||
            path.methods.some((m) => m.toLowerCase().includes(needle)),
        ),
      }))
      .filter((host) => host.paths.length > 0)
  }, [data, filter])

  const toggleHost = (host: string) => {
    setCollapsed((prev) => {
      const next = new Set(prev)
      if (next.has(host)) next.delete(host)
      else next.add(host)
      return next
    })
  }

  const copyUrl = async (host: string, path: string) => {
    const url = `https://${host}${path.startsWith('/') ? path : `/${path}`}`
    try {
      await navigator.clipboard.writeText(url)
      setCopied(url)
      window.setTimeout(() => setCopied(null), 1400)
    } catch {
      setError('Clipboard access was denied. Select the URL manually from the Proxy tab.')
    }
  }

  return (
    <div className="p-6 h-full overflow-y-auto">
      <div className="max-w-5xl mx-auto">
        <div className="flex items-start justify-between gap-4 mb-5">
          <div>
            <h1 className="text-xl font-bold text-gray-100 flex items-center gap-2">
              <Globe size={20} className="text-purple-400" />
              Site Map
            </h1>
            <p className="text-sm text-gray-400 mt-1">
              Every host and path captured in this session, aggregated like Burp's target tree.
            </p>
          </div>
          <button
            onClick={load}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-2 text-xs rounded-lg border border-gray-700 bg-gray-900 hover:bg-gray-800 disabled:opacity-50 text-gray-300 transition-colors"
          >
            <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
            Refresh
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3 mb-4">
          <div className="flex-1 min-w-[220px] flex items-center gap-2 bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 focus-within:border-purple-500">
            <Search size={14} className="text-gray-500 shrink-0" />
            <input
              value={filter}
              onChange={(event) => setFilter(event.target.value)}
              placeholder="Filter by host, path or method…"
              className="flex-1 bg-transparent outline-none text-sm text-gray-200 placeholder:text-gray-600"
              aria-label="Filter site map"
            />
          </div>
          {data && (
            <div className="flex items-center gap-3 text-xs text-gray-400">
              <span>{data.total_hosts} hosts</span>
              <span className="text-gray-700">•</span>
              <span>{data.total_paths} paths</span>
              {data.truncated && (
                <span className="flex items-center gap-1 text-amber-400">
                  <AlertTriangle size={12} /> partial
                </span>
              )}
            </div>
          )}
        </div>

        {error && (
          <div role="alert" className="mb-4 flex items-start justify-between gap-3 p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-sm text-red-300">
            <span>{error}</span>
            <button onClick={load} className="shrink-0 text-xs underline hover:text-red-200">Retry</button>
          </div>
        )}

        {loading && !data && (
          <div role="status" className="flex items-center justify-center py-24 text-gray-500 text-sm">
            <Loader2 size={18} className="animate-spin mr-2" /> Building the site map…
          </div>
        )}

        {!loading && data && hosts.length === 0 && (
          <div className="text-center py-24 border border-dashed border-gray-800 rounded-xl">
            <Globe size={28} className="mx-auto text-gray-700 mb-3" />
            <p className="text-sm text-gray-400">
              {filter ? 'No host or path matches this filter.' : 'No traffic captured yet in this session.'}
            </p>
            <p className="text-xs text-gray-600 mt-1">
              Browse a target through the proxy or the embedded browser, then refresh.
            </p>
          </div>
        )}

        <div className="space-y-2">
          {hosts.map((host) => {
            const isCollapsed = collapsed.has(host.host)
            return (
              <div key={host.host} className="border border-gray-800 rounded-xl overflow-hidden bg-gray-900/40">
                <button
                  onClick={() => toggleHost(host.host)}
                  aria-expanded={!isCollapsed}
                  className="w-full flex items-center gap-2 px-4 py-3 hover:bg-gray-800/40 transition-colors text-left"
                >
                  {isCollapsed ? <ChevronRight size={14} className="text-gray-500" /> : <ChevronDown size={14} className="text-gray-500" />}
                  <span className="font-mono text-sm text-gray-100 truncate">{host.host}</span>
                  <span className="ml-auto text-[10px] text-gray-500 shrink-0">
                    {host.paths.length} paths · {host.hits} hits
                  </span>
                </button>

                {!isCollapsed && (
                  <div className="border-t border-gray-800 divide-y divide-gray-800/60">
                    {host.paths.map((path) => {
                      const url = `${host.host}${path.path}`
                      return (
                        <div key={`${host.host}${path.path}`} className="flex items-center gap-2 px-4 py-2 hover:bg-gray-800/30 group">
                          <div className="flex gap-1 shrink-0 w-[72px]">
                            {path.methods.map((method) => (
                              <span key={method} className={`text-[10px] font-bold font-mono ${methodColor(method)}`}>
                                {method}
                              </span>
                            ))}
                          </div>
                          <span className="font-mono text-xs text-gray-300 truncate flex-1" title={url}>
                            {path.path || '/'}
                          </span>
                          <div className="flex gap-1 shrink-0">
                            {path.statuses.slice(0, 4).map((status) => (
                              <span key={status} className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${statusColor(status)}`}>
                                {status}
                              </span>
                            ))}
                          </div>
                          <span className="text-[10px] text-gray-600 font-mono w-12 text-right shrink-0">{path.hits}×</span>
                          <div className="flex items-center gap-1 opacity-0 group-hover:opacity-100 focus-within:opacity-100 transition-opacity shrink-0">
                            <button
                              onClick={() => copyUrl(host.host, path.path)}
                              title="Copy URL"
                              aria-label={`Copy ${url}`}
                              className="p-1 rounded text-gray-500 hover:text-gray-200 hover:bg-gray-700"
                            >
                              <Copy size={12} />
                            </button>
                            <button
                              onClick={() => navigate(`/workbench?tool=history&search=${encodeURIComponent(`${host.host}${path.path}`)}`)}
                              title="Open in Workbench history"
                              aria-label="Open in Workbench history"
                              className="p-1 rounded text-gray-500 hover:text-gray-200 hover:bg-gray-700"
                            >
                              <ExternalLink size={12} />
                            </button>
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            )
          })}
        </div>

        {copied && (
          <div role="status" className="fixed bottom-6 right-6 px-4 py-2 rounded-lg bg-gray-900 border border-purple-500/40 text-xs text-purple-200 shadow-lg">
            Copied {copied}
          </div>
        )}
      </div>
    </div>
  )
}
