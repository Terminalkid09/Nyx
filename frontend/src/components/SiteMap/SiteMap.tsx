import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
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
  FolderSearch,
  Play,
  Square,
  X,
} from 'lucide-react'
import { WordlistSelect } from '../Wordlists/WordlistSelect'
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
  origin?: string
  hits: number
  paths: PathNode[]
}

interface SiteMapData {
  hosts: HostNode[]
  total_hosts: number
  total_paths: number
  truncated: boolean
}

interface DiscoveredPath {
  url: string
  path: string
  method: string
  status_code: number
  size: number
  time_ms: number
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
  const [showDiscovery, setShowDiscovery] = useState(false)
  const [discoveryTarget, setDiscoveryTarget] = useState('')
  const [discoveryWordlist, setDiscoveryWordlist] = useState('')
  const [discoveryExtensions, setDiscoveryExtensions] = useState('')
  const [discoveryJobId, setDiscoveryJobId] = useState<string | null>(null)
  const [discoveryStatus, setDiscoveryStatus] = useState('')
  const [discoveryProgress, setDiscoveryProgress] = useState({ completed: 0, total: 0 })
  const [discovered, setDiscovered] = useState<DiscoveredPath[]>([])
  const [discoveryError, setDiscoveryError] = useState('')
  const discoveryPoll = useRef<ReturnType<typeof setInterval> | null>(null)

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

  useEffect(() => () => {
    if (discoveryPoll.current) clearInterval(discoveryPoll.current)
  }, [])

  const stopDiscoveryPoll = () => {
    if (discoveryPoll.current) {
      clearInterval(discoveryPoll.current)
      discoveryPoll.current = null
    }
  }

  const pollDiscovery = (jobId: string) => {
    stopDiscoveryPoll()
    discoveryPoll.current = setInterval(async () => {
      try {
        const { data: job } = await apiClient.get(`/api/content-discovery/status/${jobId}`)
        setDiscoveryStatus(job.status)
        setDiscoveryProgress({ completed: job.completed, total: job.total })
        if (Array.isArray(job.discovered) && job.discovered.length > 0) {
          setDiscovered(job.discovered)
        }
        if (['done', 'cancelled', 'error', 'blocked'].includes(job.status)) {
          stopDiscoveryPoll()
          if (job.status === 'done') load()
        }
      } catch (err: any) {
        stopDiscoveryPoll()
        setDiscoveryError(err?.response?.data?.detail || err?.message || 'Discovery status failed')
      }
    }, 2000)
  }

  const startDiscovery = async () => {
    if (!discoveryTarget.trim() || !discoveryWordlist) {
      setDiscoveryError('A target URL and a wordlist are required.')
      return
    }
    if (!activeSessionId) {
      setDiscoveryError('Select an active session before running discovery.')
      return
    }
    setDiscoveryError('')
    setDiscovered([])
    setDiscoveryProgress({ completed: 0, total: 0 })
    setDiscoveryStatus('pending')
    try {
      const extensions = discoveryExtensions
        .split(',')
        .map((value) => value.trim())
        .filter(Boolean)
      const { data } = await apiClient.post('/api/content-discovery/start', {
        target_url: discoveryTarget.trim(),
        wordlist_path: discoveryWordlist,
        extensions: extensions.length > 0 ? extensions : [''],
        methods: ['GET'],
        throttle_ms: 0,
        session_id: activeSessionId,
        concurrency: 20,
        recursive: false,
        max_depth: 1,
      })
      setDiscoveryJobId(data.job_id)
      pollDiscovery(data.job_id)
    } catch (err: any) {
      setDiscoveryError(err?.response?.data?.detail || err?.message || 'Could not start discovery')
      setDiscoveryStatus('')
    }
  }

  const stopDiscovery = async () => {
    if (!discoveryJobId) return
    try {
      await apiClient.post(`/api/content-discovery/stop/${discoveryJobId}`)
      setDiscoveryStatus('cancelled')
      stopDiscoveryPoll()
    } catch (err: any) {
      setDiscoveryError(err?.response?.data?.detail || err?.message || 'Could not stop discovery')
    }
  }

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
          <div className="flex items-center gap-2 shrink-0">
            <button
              onClick={() => {
                setShowDiscovery((visible) => !visible)
                if (!discoveryTarget && data?.hosts[0]) {
                  setDiscoveryTarget(data.hosts[0].origin || `http://${data.hosts[0].host}`)
                }
              }}
              className={`flex items-center gap-2 px-3 py-2 text-xs rounded-lg border transition-colors ${
                showDiscovery
                  ? 'border-purple-700 bg-purple-900/30 text-purple-200'
                  : 'border-gray-700 bg-gray-900 hover:bg-gray-800 text-gray-300'
              }`}
            >
              <FolderSearch size={13} />
              Discover
            </button>
            <button
              onClick={load}
              disabled={loading}
              className="flex items-center gap-2 px-3 py-2 text-xs rounded-lg border border-gray-700 bg-gray-900 hover:bg-gray-800 disabled:opacity-50 text-gray-300 transition-colors"
            >
              <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
              Refresh
            </button>
          </div>
        </div>

        {showDiscovery && (
          <div className="mb-4 rounded-xl border border-purple-900/50 bg-purple-950/10 p-4 space-y-3">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-gray-200 flex items-center gap-2">
                  <FolderSearch size={14} className="text-purple-400" />
                  Directory discovery
                </h2>
                <p className="text-xs text-gray-500 mt-1">
                  Runs the bundled content-discovery engine against this base URL. It is wordlist-bound:
                  a miss means the path was not in the list, not that it does not exist.
                </p>
              </div>
              <button
                onClick={() => setShowDiscovery(false)}
                className="p-1 rounded text-gray-500 hover:text-gray-200 hover:bg-gray-800"
                aria-label="Close directory discovery"
              >
                <X size={14} />
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-[10px] text-gray-500 mb-1">Base URL</label>
                <input
                  value={discoveryTarget}
                  onChange={(event) => setDiscoveryTarget(event.target.value)}
                  placeholder="http://127.0.0.1:4280"
                  className="w-full bg-gray-900 border border-gray-700 rounded px-2 py-1.5 text-xs text-gray-200 font-mono"
                />
              </div>
              <div>
                <label className="block text-[10px] text-gray-500 mb-1">Wordlist</label>
                <WordlistSelect value={discoveryWordlist} onChange={setDiscoveryWordlist} compact />
              </div>
              <div className="md:col-span-2">
                <label className="block text-[10px] text-gray-500 mb-1">
                  Extensions (comma-separated; empty means the raw word)
                </label>
                <input
                  value={discoveryExtensions}
                  onChange={(event) => setDiscoveryExtensions(event.target.value)}
                  placeholder=".php,.bak,.txt"
                  className="w-full bg-gray-900 border border-gray-700 rounded px-2 py-1.5 text-xs text-gray-200 font-mono"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                onClick={startDiscovery}
                disabled={['pending', 'running'].includes(discoveryStatus) || !discoveryWordlist || !discoveryTarget.trim()}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-purple-600 hover:bg-purple-700 disabled:opacity-40 text-xs font-medium text-white"
              >
                <Play size={12} /> Start discovery
              </button>
              {['pending', 'running'].includes(discoveryStatus) && (
                <button
                  onClick={stopDiscovery}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded border border-red-800 text-red-300 hover:bg-red-950/40 text-xs"
                >
                  <Square size={11} /> Stop
                </button>
              )}
              {discoveryStatus && (
                <span className="text-[11px] text-gray-400">
                  {discoveryStatus}
                  {discoveryProgress.total > 0 &&
                    ` · ${discoveryProgress.completed}/${discoveryProgress.total} requests`}
                </span>
              )}
              {discovered.length > 0 && (
                <span className="text-[11px] text-emerald-400">{discovered.length} paths found</span>
              )}
            </div>

            {discoveryError && (
              <div role="alert" className="text-[11px] text-red-300 bg-red-950/30 border border-red-900/50 rounded p-2">
                {discoveryError}
              </div>
            )}

            {discovered.length > 0 && (
              <div className="max-h-64 overflow-auto rounded border border-gray-800 bg-gray-950/60">
                <table className="w-full text-[11px]">
                  <thead className="sticky top-0 bg-gray-950 text-gray-500">
                    <tr className="border-b border-gray-800">
                      <th className="text-left px-2 py-1.5 font-medium">Status</th>
                      <th className="text-left px-2 py-1.5 font-medium">Path</th>
                      <th className="text-right px-2 py-1.5 font-medium">Size</th>
                      <th className="text-right px-2 py-1.5 font-medium">Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {discovered.map((item) => (
                      <tr key={`${item.method}-${item.url}`} className="border-b border-gray-900/70 hover:bg-gray-900/50">
                        <td className="px-2 py-1 font-mono">
                          <span className={`px-1.5 py-0.5 rounded border ${statusColor(item.status_code)}`}>
                            {item.status_code}
                          </span>
                        </td>
                        <td className="px-2 py-1 font-mono text-gray-300 break-all">{item.path || item.url}</td>
                        <td className="px-2 py-1 text-right text-gray-500">{item.size}B</td>
                        <td className="px-2 py-1 text-right text-gray-500">{item.time_ms}ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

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
