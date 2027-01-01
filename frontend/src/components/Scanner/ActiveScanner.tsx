import { useCallback, useEffect, useRef, useState } from 'react'
import { useSearchParams, useLocation } from 'react-router-dom'
import {
  cancelScanJob,
  enqueueActiveScan,
  fetchActiveScanJob,
  fetchScanJob,
  type ScanQueueJob,
} from '../../api/endpoints/activeScanner'
import { useProxyStore } from '../../store/useProxyStore'
import { useSessionStore } from '../../store/useSessionStore'
import { ProxyRequestPicker } from '../ProxyRequestPicker/ProxyRequestPicker'

const CHECKS = [
  { id: 'sqli', label: 'SQL Injection', severity: 'high' },
  { id: 'xss', label: 'Cross-Site Scripting', severity: 'high' },
  { id: 'ssrf', label: 'SSRF', severity: 'critical' },
  { id: 'open_redirect', label: 'Open Redirect', severity: 'medium' },
  { id: 'lfi', label: 'Local File Inclusion', severity: 'high' },
  { id: 'idor', label: 'Insecure Direct Object Ref.', severity: 'high' },
  { id: 'ssti', label: 'Server-Side Template Inj.', severity: 'high' },
  { id: 'xxe', label: 'XML External Entity', severity: 'high' },
]

export function ActiveScanner() {
  const requests = useProxyStore((s) => s.requests)
  const activeSessionId = useSessionStore((s) => s.activeSessionId)
  const [searchParams] = useSearchParams()
  const location = useLocation()
  const navState = (location.state || {}) as Record<string, any>
  const queryUrl = searchParams.get('url') || navState.url || ''

  const [selectedReqId, setSelectedReqId] = useState('')
  const [customUrl, setCustomUrl] = useState(queryUrl)
  const [customMethod, setCustomMethod] = useState(navState.method || 'GET')
  const [customHeaders, setCustomHeaders] = useState<string>(
    typeof navState.headers === 'string'
      ? navState.headers
      : Object.entries(navState.headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n'),
  )
  const [customBody, setCustomBody] = useState(navState.body || '')
  const [useCustomUrl, setUseCustomUrl] = useState(!!queryUrl || !!navState.url)
  const [linkedRequestId, setLinkedRequestId] = useState<string>(navState.request_id || '')
  const navKey = useRef(location.key)
  const [selectedChecks, setSelectedChecks] = useState<string[]>([])
  const [depth, setDepth] = useState('balanced')
  const [results, setResults] = useState<any[] | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [queueJob, setQueueJob] = useState<ScanQueueJob | null>(null)
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null)

  const stopPolling = useCallback(() => {
    if (pollRef.current) {
      clearInterval(pollRef.current)
      pollRef.current = null
    }
  }, [])

  const pollJob = useCallback((id: string) => {
    stopPolling()
    pollRef.current = setInterval(async () => {
      try {
        const job = await fetchScanJob(id)
        setQueueJob(job)
        if (['done', 'cancelled', 'failed'].includes(job.status)) {
          stopPolling()
          setLoading(false)
          setResults(job.results || [])
          if (job.error) setError(job.error)
        }
      } catch (err: any) {
        stopPolling()
        setLoading(false)
        setError(err?.response?.data?.detail || err?.message || 'Could not read the scan queue')
      }
    }, 1000)
  }, [stopPolling])

  useEffect(() => {
    let mounted = true
    if (activeSessionId) {
      fetchActiveScanJob(activeSessionId)
        .then((job) => {
          if (!mounted || !job) return
          setQueueJob(job)
          if (job.status === 'pending' || job.status === 'running') {
            setLoading(true)
            pollJob(job.id)
          } else if (job.results?.length) {
            setResults(job.results)
          }
        })
        .catch(() => {})
    }
    return () => {
      mounted = false
      stopPolling()
    }
  }, [activeSessionId, pollJob, stopPolling])

  // The panel is kept mounted across Workbench tab switches: a new "Scan"
  // action from History/Triage must replace the prefill instead of being
  // ignored because the component no longer remounts.
  useEffect(() => {
    if (navKey.current === location.key) return
    navKey.current = location.key
    if (!navState.url) return
    setCustomUrl(navState.url)
    setCustomMethod(navState.method || 'GET')
    setCustomHeaders(
      typeof navState.headers === 'string'
        ? navState.headers
        : Object.entries(navState.headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n'),
    )
    setCustomBody(navState.body || '')
    setUseCustomUrl(true)
    setLinkedRequestId(navState.request_id || '')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.key])

  useEffect(() => {
    if (customUrl && !selectedReqId) {
      const found = (requests || []).find(r => r.url?.includes(customUrl))
      if (found) setSelectedReqId(found.id)
    }
  }, [customUrl, requests, selectedReqId])

  useEffect(() => {
    if (navState.cwe && navState.cwe.includes('89')) {
      setSelectedChecks(prev => prev.includes('sqli') ? prev : [...prev, 'sqli'])
    }
  }, [navState.cwe])

  const toggleCheck = (id: string) => {
    setSelectedChecks((prev) =>
      prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id],
    )
  }

  function extractParams(url: string): string[] {
    try {
      const u = new URL(url)
      return [...u.searchParams.keys()]
    } catch {
      return []
    }
  }

  const runScan = async () => {
    let scanUrl: string
    let scanMethod: string
    let scanHeaders: Record<string, string>
    let scanBody: string
    let scanRequestId: string | null = null
    let scanResponseStatus: number | null = null

    if (useCustomUrl) {
      if (!customUrl) { setError('Enter a target URL'); return }
      scanUrl = customUrl
      scanMethod = customMethod || 'GET'
      scanHeaders = {}
      const seen = new Set<string>()
      customHeaders.split('\n').forEach((line) => {
        const idx = line.indexOf(':')
        if (idx > 0) {
          const k = line.slice(0, idx).trim()
          const v = line.slice(idx + 1).trim()
          if (k && !seen.has(k.toLowerCase())) { seen.add(k.toLowerCase()); scanHeaders[k] = v }
        }
      })
      scanBody = customBody
    } else {
      const req = requests.find((r) => r.id === selectedReqId)
      if (!req) {
        setError('Selected request not found. It may have been removed from the log.')
        return
      }
      scanUrl = req.url
      scanMethod = req.method
      scanHeaders = req.request_headers || {}
      scanBody = req.request_body || ''
      // Link the findings to the captured request so triage "retest" can
      // replay exactly this request instead of failing with no association.
      scanRequestId = req.id
      scanResponseStatus = req.response_status ?? null
    }
    if (selectedChecks.length === 0) return

    setLoading(true)
    setError('')
    setResults(null)

    const params = extractParams(scanUrl)
    try {
      const job = await enqueueActiveScan({
        base_request: {
          method: scanMethod,
          url: scanUrl,
          headers: scanHeaders,
          body: scanBody,
          request_headers: scanHeaders,
          request_body: scanBody,
          response_status: scanResponseStatus,
        },
        target_params: params.length > 0 ? params : [''],
        checks: selectedChecks,
        depth,
        // Without the session id the scan bypasses the session's scope rules
        // and the findings land in the default session.
        session_id: navState.request_session_id || activeSessionId,
        request_id: linkedRequestId || scanRequestId,
      })
      setQueueJob(job)
      setLoading(true)
      pollJob(job.id)
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
      setLoading(false)
    }
  }

  const cancelScan = async () => {
    if (!queueJob) return
    try {
      const job = await cancelScanJob(queueJob.id)
      setQueueJob(job)
      stopPolling()
      setLoading(false)
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  return (
    <div className="flex flex-col h-full">
      <div className="p-2 border-b border-gray-800 text-sm font-medium text-gray-300">
        Active Scanner
      </div>
      <div className="flex-1 p-4 space-y-4 overflow-auto">
        <div className="flex items-center gap-2 mb-2">
          <label className="flex items-center gap-1.5 text-xs text-gray-500 cursor-pointer">
            <input type="checkbox" checked={useCustomUrl} onChange={() => setUseCustomUrl(!useCustomUrl)} className="accent-purple-500" />
            Custom URL
          </label>
        </div>
        {useCustomUrl ? (
          <div className="space-y-3">
            <div>
              <label className="text-xs text-gray-500 block mb-1">Target URL</label>
              <input
                className="w-full bg-gray-800 border border-gray-700 rounded px-2 py-1 text-xs text-gray-200 font-mono"
                value={customUrl}
                onChange={(e) => setCustomUrl(e.target.value)}
                placeholder="https://example.com/page?param=value"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs text-gray-500 block mb-1">Method</label>
                <input
                  className="w-full bg-gray-800 border border-gray-700 rounded px-2 py-1 text-xs text-gray-200 font-mono"
                  value={customMethod}
                  onChange={(e) => setCustomMethod(e.target.value)}
                  placeholder="GET"
                />
              </div>
              <div>
                <label className="text-xs text-gray-500 block mb-1">Body</label>
                <input
                  className="w-full bg-gray-800 border border-gray-700 rounded px-2 py-1 text-xs text-gray-200 font-mono"
                  value={customBody}
                  onChange={(e) => setCustomBody(e.target.value)}
                  placeholder="request body"
                />
              </div>
            </div>
            <div>
              <label className="text-xs text-gray-500 block mb-1">Headers</label>
              <textarea
                className="w-full bg-gray-800 border border-gray-700 rounded px-2 py-1 text-xs text-gray-200 font-mono h-16"
                value={customHeaders}
                onChange={(e) => setCustomHeaders(e.target.value)}
                placeholder={'Host: example.com\r\nCookie: x=y'}
              />
            </div>
          </div>
        ) : (
          <div>
            <label className="text-xs text-gray-500 block mb-1">Select Request</label>
            <ProxyRequestPicker
              value={selectedReqId}
              onChange={(req) => req && setSelectedReqId(req.id)}
            />
          </div>
        )}

        <div>
          <label className="text-xs text-gray-500 block mb-1">Checks</label>
          <div className="space-y-1">
            {CHECKS.map((c) => (
              <label key={c.id} className="flex items-center gap-2 text-xs text-gray-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedChecks.includes(c.id)}
                  onChange={() => toggleCheck(c.id)}
                  className="accent-purple-500"
                />
                {c.label}
              </label>
            ))}
          </div>
        </div>

        <div>
          <label className="text-xs text-gray-500 block mb-1">Depth</label>
          <select
            value={depth}
            onChange={(e) => setDepth(e.target.value)}
            className="w-full bg-gray-800 border border-gray-700 rounded px-2 py-1 text-xs text-gray-200"
          >
            <option value="fast">fast — triage, no blind/OAST</option>
            <option value="balanced">balanced — default</option>
            <option value="deep">deep — full payloads</option>
          </select>
        </div>

        <div className="flex items-center gap-2">
          <button
            className="bg-purple-600 hover:bg-purple-700 px-3 py-1 rounded text-xs font-medium disabled:opacity-50"
            onClick={runScan}
            disabled={
              loading ||
              selectedChecks.length === 0 ||
              (useCustomUrl ? !customUrl : !selectedReqId)
            }
          >
            {loading ? 'Scanning...' : 'Queue Active Scan'}
          </button>
          {loading && queueJob && (
            <button
              className="px-2 py-1 rounded text-xs border border-red-700/50 text-red-300 hover:bg-red-900/20"
              onClick={cancelScan}
            >
              Cancel
            </button>
          )}
        </div>

        {queueJob && (queueJob.status === 'pending' || queueJob.status === 'running') && (
          <div className="space-y-1" role="status" aria-live="polite">
            <div className="flex items-center justify-between text-[11px] text-gray-400">
              <span>
                Scan queue · {queueJob.status} · {queueJob.completed_tasks}/{queueJob.total_tasks} checks
              </span>
              <span>{queueJob.progress}%</span>
            </div>
            <div className="h-1.5 bg-gray-800 rounded overflow-hidden">
              <div
                className="h-full bg-purple-500 transition-all"
                style={{ width: `${Math.max(2, queueJob.progress)}%` }}
              />
            </div>
          </div>
        )}

        {error && <div className="text-red-400 text-xs">{error}</div>}

        {results && results.length === 0 && (
          <div className="text-green-400 text-xs">No vulnerabilities found.</div>
        )}

        {results && results.length > 0 && (
          <div className="space-y-2">
            {results.map((r, i) => (
              <div key={i} className="bg-gray-900 border border-gray-800 rounded p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-bold text-orange-400">{r.title}</span>
                  {r.severity && (
                    <span className="text-[10px] uppercase text-amber-300">{r.severity}</span>
                  )}
                  {r.cwe && <span className="text-[10px] font-mono text-gray-500">{r.cwe}</span>}
                  {r.cvss_score != null && (
                    <span className="text-[10px] font-mono text-gray-500">CVSS {r.cvss_score}</span>
                  )}
                  {r.location && (
                    <span className="text-[10px] font-mono text-sky-300">location: {r.location}</span>
                  )}
                  {r.param && (
                    <span className="text-[10px] font-mono text-purple-400">param: {r.param}</span>
                  )}
                  {r.confidence && (
                    <span className={`text-[10px] px-1.5 py-0.5 rounded ${
                      r.confidence === 'confirmed'
                        ? 'bg-emerald-900/30 text-emerald-300'
                        : 'bg-amber-900/30 text-amber-300'
                    }`}>
                      {r.confidence}
                    </span>
                  )}
                </div>
                <div className="text-xs text-gray-400 mt-1">{r.description}</div>
                {r.payload && (
                  <div className="text-[10px] font-mono text-gray-400 mt-1 break-all">
                    payload: {r.payload}
                  </div>
                )}
                {r.evidence && (
                  <pre className="text-xs text-gray-500 mt-1 bg-gray-950 p-2 rounded">{r.evidence}</pre>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
