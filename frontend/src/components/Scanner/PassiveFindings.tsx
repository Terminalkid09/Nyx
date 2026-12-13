import { useState, useCallback, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'

import { apiClient } from '../../api/client'
import { useFindingsStore } from '../../store/useFindingsStore'
import { useProxyStore } from '../../store/useProxyStore'
import { useFuzzerStore } from '../../store/useFuzzerStore'
import { useAutoExploitStore } from '../../store/useAutoExploitStore'
import { useSessionStore } from '../../store/useSessionStore'
import { retestFinding, updateFinding } from '../../api/endpoints/triage'
import { NyxFinding } from '../../types'
import { Loader2, RefreshCw, AlertTriangle } from 'lucide-react'
import { EmptyState } from '../ui/EmptyState'

interface PassiveStats {
  available: boolean
  responses_seen?: number
  responses_analysed?: number
  duplicates_skipped?: number
  checks_run?: number
  checks_failed?: number
  findings_emitted?: number
  checks?: number
  cached_findings?: number
  cached_responses?: number
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'text-red-400 bg-red-400/10',
  high: 'text-orange-400 bg-orange-400/10',
  medium: 'text-yellow-400 bg-yellow-400/10',
  low: 'text-green-400 bg-green-400/10',
  info: 'text-gray-400 bg-gray-400/10',
}

export function PassiveFindings() {
  const { findings, setFindings } = useFindingsStore()
  const { setFuzzerTarget } = useFuzzerStore()
  const { setTarget: setAutoExploitTarget } = useAutoExploitStore()
  const requests = useProxyStore((s) => s.requests)
  const activeSessionId = useSessionStore((s) => s.activeSessionId)
  
  const [openMenuId, setOpenMenuId] = useState<string | null>(null)
  const navigate = useNavigate()
  const [retesting, setRetesting] = useState<Record<string, 'idle' | 'loading' | 'confirmed' | 'needs_review' | 'error'>>({})
  const [dismissed, setDismissed] = useState<Record<string, boolean>>({})
  const [loadingFindings, setLoadingFindings] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const [stats, setStats] = useState<PassiveStats | null>(null)

  // Passive scanner throughput (checks run, duplicate responses skipped).
  // A failed poll must never surface an error: the strip is informational.
  useEffect(() => {
    let mounted = true
    const loadStats = async () => {
      if (document.hidden) return
      try {
        const { data } = await apiClient.get<PassiveStats>('/api/findings/passive/stats')
        if (mounted) setStats(data)
      } catch {
        if (mounted) setStats(null)
      }
    }
    loadStats()
    const interval = setInterval(loadStats, 15000)
    return () => { mounted = false; clearInterval(interval) }
  }, [])

  useEffect(() => {
    const handleOutsideClick = () => setOpenMenuId(null)
    window.addEventListener('click', handleOutsideClick)
    return () => window.removeEventListener('click', handleOutsideClick)
  }, [])

  // Fetch history for the active session
  useEffect(() => {
    if (!activeSessionId) return
    let mounted = true
    const fetchHistory = async () => {
      setLoadingFindings(true)
      setLoadError(null)
      try {
        const { data } = await apiClient.get('/api/findings', {
          params: { session_id: activeSessionId, per_page: 500 }
        })
        if (mounted) {
          setFindings(data.items)
        }
      } catch (err: any) {
        console.error('Failed to load findings history', err)
        if (mounted) {
          setLoadError(
            err?.response?.data?.detail ||
              (err?.code === 'ECONNABORTED'
                ? 'The backend took too long to answer. It may still be starting.'
                : err?.message) ||
              'Could not load findings.'
          )
        }
      } finally {
        if (mounted) setLoadingFindings(false)
      }
    }
    fetchHistory()
    return () => { mounted = false }
  }, [activeSessionId, setFindings, reloadKey])

  const sendToRepeater = useCallback(async (f: NyxFinding) => {
    const req = requests.find((r) => r.id === f.request_id)
    if (!req) return
    try {
      await apiClient.post('/api/repeater/tabs', {
        method: req.method,
        url: req.url,
        headers: req.request_headers,
        body: req.request_body,
      })
      navigate('/workbench?tool=repeater')
    } catch {
      // silently fail
    }
  }, [requests, navigate])

  // Retest re-sends the original request through the backend (which enforces
  // scope and RoE). The backend records the outcome as triage status, so the
  // result survives a reload instead of living in this component's state.
  const retest = useCallback(async (findingId: string) => {
    setRetesting((prev) => ({ ...prev, [findingId]: 'loading' }))
    try {
      const data = await retestFinding(findingId)
      setRetesting((prev) => ({
        ...prev,
        [findingId]:
          data.result === 'confirmed'
            ? 'confirmed'
            : data.result === 'needs_review'
              ? 'needs_review'
              : 'error',
      }))
    } catch {
      setRetesting((prev) => ({ ...prev, [findingId]: 'error' }))
    }
  }, [])

  const markFalsePositive = useCallback(async (findingId: string) => {
    try {
      await updateFinding(findingId, { triage_status: 'false_positive' })
      setDismissed((prev) => ({ ...prev, [findingId]: true }))
    } catch {
      // The list reloads from the backend on the next visit; nothing to undo here.
    }
  }, [])

  return (
    <div className="flex flex-col h-full">
      <div className="p-2 border-b border-gray-800 text-sm font-medium text-gray-300 flex items-center gap-2">
        <span>Passive Scanner Findings</span>
        <span className="text-xs text-gray-500">({findings.length} total)</span>
        {stats?.available && (
          <span className="ml-auto flex items-center gap-2 text-[10px] text-gray-500 font-mono">
            <span title="Passive checks registered">{stats.checks} checks</span>
            <span className="text-gray-700">·</span>
            <span title="Distinct responses analysed">{stats.responses_analysed} analysed</span>
            <span className="text-gray-700">·</span>
            <span title="Byte-identical responses skipped by the dedup cache">
              {stats.duplicates_skipped} skipped
            </span>
            {(stats.checks_failed ?? 0) > 0 && (
              <span className="text-amber-500" title="Checks that raised an exception">
                {stats.checks_failed} failed
              </span>
            )}
          </span>
        )}
      </div>
      <div className="flex-1 overflow-auto p-2 space-y-2">
        {loadError && (
          <div role="alert" className="flex items-start justify-between gap-3 p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-300">
            <span className="flex items-start gap-2">
              <AlertTriangle size={13} className="mt-0.5 shrink-0" />
              {loadError}
            </span>
            <button
              onClick={() => setReloadKey((key) => key + 1)}
              className="shrink-0 flex items-center gap-1 underline hover:text-red-200"
            >
              <RefreshCw size={11} /> Retry
            </button>
          </div>
        )}
        {loadingFindings && findings.length === 0 && !loadError && (
          <div role="status" className="flex items-center justify-center gap-2 text-gray-500 text-xs p-8">
            <Loader2 size={14} className="animate-spin" /> Loading findings…
          </div>
        )}
        {!loadingFindings && findings.length === 0 && !loadError ? (
          <EmptyState
            compact
            icon={AlertTriangle}
            title="No passive findings yet"
            description="The passive scanner analyses every captured exchange against 211 checks. An empty list means no check matched, not that the target is safe."
            hint="Browse the target through the proxy, then retry. Active checks and authenticated areas are not covered by this panel."
          />
        ) : (
          findings.map((f) => {
            const retestState = retesting[f.id] || 'idle'
            const req = requests.find((r) => r.id === f.request_id)
            return (
              <div
                key={f.id}
                className="bg-gray-900 border border-gray-800 rounded p-3"
              >
                <div className="flex items-center gap-2 mb-1">
                  <span
                    className={`text-xs font-bold px-1.5 py-0.5 rounded ${
                      SEVERITY_COLORS[f.severity] || ''
                    }`}
                  >
                    {f.severity.toUpperCase()}
                  </span>
                  <span className="text-sm font-medium text-gray-200">{f.title}</span>
                  {f.cwe && (
                    <span className="text-xs text-gray-500 ml-auto">{f.cwe}</span>
                  )}
                  <div className="relative inline-block text-left ml-2" onClick={(e) => e.stopPropagation()}>
                    <button
                      onClick={(e) => {
                        e.stopPropagation()
                        setOpenMenuId(openMenuId === f.id ? null : f.id)
                      }}
                      className="text-gray-500 hover:text-gray-300 px-2 py-1 transition-colors"
                    >
                      ⋮
                    </button>
                    
                    {openMenuId === f.id && (
                      <div className="absolute right-0 top-6 w-40 bg-gray-800 border border-gray-700 rounded shadow-xl z-50 flex flex-col py-1 text-xs text-left">
                        <button
                          className="text-left px-3 py-1.5 hover:bg-gray-700 text-gray-200"
                          onClick={() => {
                            setOpenMenuId(null)
                            sendToRepeater(f)
                          }}
                        >
                          Send to Repeater
                        </button>

                        <button
                          className="text-left px-3 py-1.5 hover:bg-gray-700 text-gray-200"
                          onClick={() => {
                            setOpenMenuId(null)
                            retest(f.id)
                          }}
                        >
                          Retest finding
                        </button>

                        <button
                          className="text-left px-3 py-1.5 hover:bg-gray-700 text-gray-200"
                          onClick={() => {
                            setOpenMenuId(null)
                            markFalsePositive(f.id)
                          }}
                        >
                          Mark false positive
                        </button>
                        
                        <button
                          className="text-left px-3 py-1.5 hover:bg-gray-700 text-gray-200"
                          onClick={() => {
                            setOpenMenuId(null)
                            if (req) {
                              const body = req.request_body ? `\r\n${req.request_body}` : ''
                              setFuzzerTarget(req.id, `${req.method || 'GET'} ${req.path || f.url} HTTP/1.1\r\nHost: ${req.host || 'localhost'}\r\n${body}`)
                              navigate('/workbench?tool=intruder')
                            }
                          }}
                        >
                          Send to Fuzzer
                        </button>
                        
                        <button
                          className="text-left px-3 py-1.5 hover:bg-gray-700 text-purple-300 font-medium"
                          onClick={() => {
                            setOpenMenuId(null)
                            setAutoExploitTarget({
                              type: 'finding',
                              id: f.id,
                              url: f.url || '',
                              cwe: f.cwe || undefined,
                              param: f.param || undefined,
                            })
                            navigate('/auto-exploit')
                          }}
                        >
                          Send to Auto-Exploit
                        </button>
                      </div>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2 mt-1 text-[10px] font-mono">
                  {f.location && <span className="px-1.5 py-0.5 rounded bg-sky-900/30 text-sky-300">location: {f.location}</span>}
                  {f.param && <span className="px-1.5 py-0.5 rounded bg-purple-900/30 text-purple-300">param: {f.param}</span>}
                  {f.confidence && (
                    <span className={`px-1.5 py-0.5 rounded ${
                      f.confidence === 'confirmed'
                        ? 'bg-emerald-900/30 text-emerald-300'
                        : 'bg-amber-900/30 text-amber-300'
                    }`}>
                      {f.confidence}
                    </span>
                  )}
                  {f.payload && <span className="px-1.5 py-0.5 rounded bg-gray-800 text-gray-300 truncate max-w-[240px]" title={f.payload}>payload: {f.payload}</span>}
                </div>
                <p className="text-xs text-gray-400">{f.description}</p>
                {f.evidence && (
                  <pre className="mt-2 text-xs text-gray-500 bg-gray-950 p-2 rounded overflow-x-auto">
                    {f.evidence}
                  </pre>
                )}
                {f.remediation && (
                  <div className="mt-2 text-xs text-green-400">
                    Fix: {f.remediation}
                  </div>
                )}
                {dismissed[f.id] && (
                  <div className="mt-2 text-xs px-2 py-1 rounded inline-block text-gray-400 bg-gray-800/60">
                    Dismissed as false positive — excluded from reports
                  </div>
                )}
                {retestState !== 'idle' && retestState !== 'loading' && (
                  <div
                    className={`mt-2 text-xs px-2 py-1 rounded inline-block ${
                      retestState === 'confirmed'
                        ? 'text-green-400 bg-green-400/10'
                        : retestState === 'needs_review'
                        ? 'text-yellow-400 bg-yellow-400/10'
                        : 'text-red-400 bg-red-400/10'
                    }`}
                  >
                    {retestState === 'confirmed' && 'Confirmed — still reproducible'}
                    {retestState === 'needs_review' && 'Needs review — the response changed'}
                    {retestState === 'error' && 'Retest failed'}
                  </div>
                )}
                {retestState === 'loading' && (
                  <div className="mt-2 text-xs text-gray-500">Retesting…</div>
                )}
              </div>
            )
          })
        )}
      </div>
    </div>
  )
}
