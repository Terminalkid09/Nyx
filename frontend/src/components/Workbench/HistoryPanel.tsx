import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useVirtualizer } from '@tanstack/react-virtual'
import { Globe, Loader2, Play, RefreshCw, Repeat, Search } from 'lucide-react'
import { useSessionStore } from '../../store/useSessionStore'
import {
  fetchHistory,
  replayRecord,
  type WorkbenchRecord,
} from '../../api/endpoints/workbench'
import { HandoffMenu } from '../HandoffMenu'
import { repeaterState, scannerState, type RequestSeed } from '../../utils/requestHandoff'

const SOURCES = ['all', 'proxy', 'repeater', 'intruder', 'scanner', 'browser', 'workbench']
const METHODS = ['', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']

const SOURCE_STYLE: Record<string, string> = {
  proxy: 'bg-sky-900/40 text-sky-300 border-sky-800/50',
  repeater: 'bg-purple-900/40 text-purple-300 border-purple-800/50',
  intruder: 'bg-amber-900/40 text-amber-300 border-amber-800/50',
  scanner: 'bg-red-900/40 text-red-300 border-red-800/50',
  browser: 'bg-emerald-900/40 text-emerald-300 border-emerald-800/50',
  workbench: 'bg-gray-800 text-gray-300 border-gray-700',
}

function statusColor(status: number | null): string {
  if (status == null) return 'text-gray-500'
  if (status < 300) return 'text-green-400'
  if (status < 400) return 'text-yellow-400'
  if (status < 500) return 'text-orange-400'
  return 'text-red-400'
}

function headersText(headers: Record<string, string> | null | undefined): string {
  return Object.entries(headers || {})
    .map(([key, value]) => `${key}: ${value}`)
    .join('\n')
}

function formatTime(value: string): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value || '—'
  return date.toLocaleTimeString([], { hour12: false })
}

function HeaderTable({ headers }: { headers: Record<string, string> | null | undefined }) {
  const entries = Object.entries(headers || {})
  if (entries.length === 0) return <div className="text-xs text-gray-500 p-2">No headers</div>
  return (
    <div className="max-h-52 overflow-auto border-b border-gray-800">
      {entries.map(([key, value]) => (
        <div key={key} className="flex gap-2 px-2 py-0.5 text-[11px] font-mono border-b border-gray-900/60">
          <span className="text-gray-500 shrink-0">{key}:</span>
          <span className="text-gray-300 break-all">{value}</span>
        </div>
      ))}
    </div>
  )
}

export function HistoryPanel({ active = true }: { active?: boolean }) {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const initialSearch = searchParams.get('search') || ''
  const sessionId = useSessionStore((state) => state.activeSessionId)
  const [records, setRecords] = useState<WorkbenchRecord[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [source, setSource] = useState('all')
  const [method, setMethod] = useState('')
  const [status, setStatus] = useState('')
  const [search, setSearch] = useState(initialSearch)
  const [committedSearch, setCommittedSearch] = useState(initialSearch)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [replaying, setReplaying] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [detailTab, setDetailTab] = useState<'request' | 'response' | 'raw'>('response')
  const [perPage, setPerPage] = useState(250)
  const listRef = useRef<HTMLDivElement>(null)

  // The panel stays mounted while the operator switches tools. "Show in
  // Proxy" (and any other link that changes ?search=) must still update the
  // filter instead of remounting the component.
  useEffect(() => {
    const next = searchParams.get('search') || ''
    if (!next || next === committedSearch) return
    setSearch(next)
    setCommittedSearch(next)
    setPage(1)
  }, [searchParams, committedSearch])
  const rowVirtualizer = useVirtualizer({
    count: records.length,
    getScrollElement: () => listRef.current,
    estimateSize: () => 26,
    overscan: 12,
    // jsdom reports a 0px scroll viewport; the fixed initial rect keeps the
    // first window rendered so tests and the first paint both see rows.
    initialRect: { width: 800, height: 600 },
  })

  useEffect(() => {
    // The scroll element is null on the first render. Measure once it exists
    // so the virtual window is populated immediately instead of waiting for
    // the first scroll event (jsdom never fires one).
    rowVirtualizer.measure()
  }, [records.length, rowVirtualizer])

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await fetchHistory({
        session_id: sessionId,
        source: source === 'all' ? undefined : source,
        method: method || undefined,
        status: status ? Number(status) : undefined,
        search: committedSearch || undefined,
        page,
        per_page: perPage,
      })
      setRecords(data.items)
      setTotal(data.total)
    } catch (err: any) {
      setError(err?.message || 'Could not load traffic history')
    } finally {
      setLoading(false)
    }
  }, [committedSearch, method, page, perPage, sessionId, source, status])

  // Workbench keeps this panel mounted while another tool is visible. Reload
  // when it becomes active again so traffic captured by the browser/Repeater
  // in the meantime appears without a full page reload.
  useEffect(() => {
    if (active) load()
  }, [active, load])

  const selected = useMemo(
    () => records.find((record) => record.id === selectedId) || null,
    [records, selectedId],
  )

  const seedFor = useCallback((record: WorkbenchRecord): RequestSeed => ({
    method: record.method,
    url: record.url,
    headers: record.request_headers,
    body: record.request_body || '',
    requestId: record.id,
    parentId: record.id,
    requestSessionId: record.session_id,
  }), [])

  const sendToRepeater = useCallback(
    (record: WorkbenchRecord) => {
      navigate('/workbench?tool=repeater', { state: repeaterState(seedFor(record)) })
    },
    [navigate, seedFor],
  )

  const sendToScanner = useCallback(
    (record: WorkbenchRecord) => {
      navigate('/workbench?tool=scanner', { state: scannerState(seedFor(record)) })
    },
    [navigate, seedFor],
  )

  const openInBrowser = useCallback(
    (record: WorkbenchRecord) => {
      navigate('/workbench?tool=browser', { state: { url: record.url } })
    },
    [navigate],
  )

  const replay = useCallback(
    async (record: WorkbenchRecord) => {
      setReplaying(record.id)
      try {
        const result = await replayRecord(record.id)
        await load()
        if (result.record_id) setSelectedId(result.record_id)
      } catch (err: any) {
        setError(err?.message || 'Replay failed')
      } finally {
        setReplaying(null)
      }
    },
    [load],
  )

  const totalPages = Math.max(1, Math.ceil(total / perPage))

  return (
    <div className="flex flex-col h-full bg-gray-900 min-h-0">
      <div className="flex flex-wrap items-center gap-2 px-2 py-1.5 border-b border-gray-800 bg-gray-800/40 text-xs">
        <span className="text-gray-300 font-medium">Traffic history</span>
        <span className="text-gray-600">{total} records</span>
        <div className="flex-1" />
        <select
          className="bg-gray-900 border border-gray-700 rounded px-1.5 py-0.5 text-gray-300"
          value={source}
          onChange={(event) => { setSource(event.target.value); setPage(1) }}
          aria-label="Filter by source"
        >
          {SOURCES.map((item) => (
            <option key={item} value={item}>{item === 'all' ? 'All sources' : item}</option>
          ))}
        </select>
        <select
          className="bg-gray-900 border border-gray-700 rounded px-1.5 py-0.5 text-gray-300"
          value={method}
          onChange={(event) => { setMethod(event.target.value); setPage(1) }}
          aria-label="Filter by method"
        >
          {METHODS.map((item) => (
            <option key={item} value={item}>{item || 'All methods'}</option>
          ))}
        </select>
        <input
          className="bg-gray-900 border border-gray-700 rounded px-1.5 py-0.5 w-16 text-gray-300 font-mono"
          placeholder="status"
          inputMode="numeric"
          value={status}
          onChange={(event) => {
            const value = event.target.value.replace(/\D/g, '').slice(0, 3)
            setStatus(value)
            setPage(1)
          }}
          aria-label="Filter by status"
        />
        <div className="flex items-center bg-gray-900 border border-gray-700 rounded">
          <Search className="w-3 h-3 text-gray-500 ml-1.5" />
          <input
            className="bg-transparent text-gray-300 px-1.5 py-0.5 w-40 outline-none"
            placeholder="host or path"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter') {
                setCommittedSearch(search)
                setPage(1)
              }
            }}
          />
        </div>
        <select
          className="bg-gray-900 border border-gray-700 rounded px-1.5 py-0.5 text-gray-300"
          value={perPage}
          onChange={(event) => { setPerPage(Number(event.target.value)); setPage(1) }}
          aria-label="Records per page"
          title="Records per page"
        >
          <option value={100}>100 / page</option>
          <option value={250}>250 / page</option>
          <option value={500}>500 / page</option>
        </select>
        <button
          className="p-1 rounded hover:bg-gray-700 text-gray-400 hover:text-gray-200"
          onClick={load}
          title="Refresh"
        >
          {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
        </button>
      </div>

      {error && <div className="text-xs text-red-300 bg-red-900/20 px-2 py-1">{error}</div>}

      <div className="flex flex-1 min-h-0">
        <div className="flex flex-col flex-1 min-w-0 border-r border-gray-800">
          <div className="flex items-center gap-2 px-2 py-1 text-[10px] uppercase tracking-wide text-gray-500 border-b border-gray-800 bg-gray-900">
            <span className="w-14">Source</span>
            <span className="w-12">Method</span>
            <span className="flex-1">Host / path</span>
            <span className="w-12 text-right">Status</span>
            <span className="w-14 text-right">Time</span>
          </div>
          <div ref={listRef} className="flex-1 overflow-auto">
            {records.length === 0 && loading && (
              <div className="flex items-center justify-center h-full text-gray-500 text-xs gap-2 p-4">
                <Loader2 className="w-4 h-4 animate-spin" />
                Loading traffic…
              </div>
            )}
            {records.length === 0 && !loading && (
              <div className="flex flex-col items-center justify-center h-full text-gray-500 text-xs gap-1 p-4">
                <span>No traffic records yet.</span>
                <span className="text-gray-600">Capture proxy traffic or send a request from Repeater.</span>
              </div>
            )}
            {records.length > 0 && (
              <div style={{ height: rowVirtualizer.getTotalSize(), position: 'relative' }}>
                {rowVirtualizer.getVirtualItems().map((virtualRow) => {
                  const record = records[virtualRow.index]
                  if (!record) return null
                  return (
                    <button
                      key={record.id}
                      data-index={virtualRow.index}
                      className={`absolute left-0 top-0 w-full flex items-center gap-2 px-2 text-left text-xs border-b border-gray-900/70 hover:bg-gray-800/60 ${
                        selectedId === record.id ? 'bg-gray-800' : ''
                      }`}
                      style={{ height: virtualRow.size, transform: `translateY(${virtualRow.start}px)` }}
                      onClick={() => setSelectedId(record.id)}
                    >
                      <span className={`w-14 shrink-0 px-1 py-0.5 rounded border text-[9px] text-center truncate ${SOURCE_STYLE[record.source] || SOURCE_STYLE.workbench}`}>
                        {record.source}
                      </span>
                      <span className="w-12 shrink-0 font-mono text-purple-300">{record.method}</span>
                      <span className="flex-1 min-w-0 truncate text-gray-300">
                        <span className="text-gray-500">{record.host}</span>
                        {record.path}
                      </span>
                      <span className={`w-12 shrink-0 text-right font-mono ${statusColor(record.response_status)}`}>
                        {record.response_status ?? '…'}
                      </span>
                      <span className="w-14 shrink-0 text-right font-mono text-gray-500">
                        {record.response_time_ms != null ? `${record.response_time_ms}ms` : '—'}
                      </span>
                    </button>
                  )
                })}
              </div>
            )}
          </div>
          <div className="flex items-center justify-between px-2 py-1 border-t border-gray-800 text-[11px] text-gray-500">
            <span>{formatTime(records[0]?.timestamp || '')}</span>
            <div className="flex items-center gap-2">
              <button
                className="px-1.5 py-0.5 rounded hover:bg-gray-800 disabled:opacity-40"
                disabled={page <= 1}
                onClick={() => setPage((value) => Math.max(1, value - 1))}
              >
                Prev
              </button>
              <span>{page} / {totalPages}</span>
              <button
                className="px-1.5 py-0.5 rounded hover:bg-gray-800 disabled:opacity-40"
                disabled={page >= totalPages}
                onClick={() => setPage((value) => value + 1)}
              >
                Next
              </button>
            </div>
          </div>
        </div>

        <div className="w-1/2 min-w-0 flex flex-col">
          {!selected ? (
            <div className="flex items-center justify-center h-full text-xs text-gray-500">
              Select a record to inspect it
            </div>
          ) : (
            <>
              <div className="flex items-center gap-2 px-2 py-1.5 border-b border-gray-800 bg-gray-800/60 text-xs">
                <span className="font-mono text-purple-300">{selected.method}</span>
                <span className="truncate text-gray-300 flex-1">{selected.url}</span>
                <button
                  className="flex items-center gap-1 px-1.5 py-0.5 rounded bg-purple-600/20 border border-purple-700/40 text-purple-200 hover:bg-purple-600/30"
                  onClick={() => sendToRepeater(selected)}
                  title="Open this request in Repeater"
                >
                  <Repeat className="w-3 h-3" /> Repeater
                </button>
                <button
                  className="flex items-center gap-1 px-1.5 py-0.5 rounded border border-gray-700 text-gray-300 hover:bg-gray-700"
                  onClick={() => sendToScanner(selected)}
                  title="Scan this request with the active scanner"
                >
                  Scan
                </button>
                <HandoffMenu seed={seedFor(selected)} />
                <button
                  className="flex items-center gap-1 px-1.5 py-0.5 rounded border border-gray-700 text-gray-300 hover:bg-gray-700"
                  onClick={() => openInBrowser(selected)}
                  title="Open this URL in the integrated browser"
                >
                  <Globe className="w-3 h-3" /> Browser
                </button>
                <button
                  className="flex items-center gap-1 px-1.5 py-0.5 rounded border border-gray-700 text-gray-300 hover:bg-gray-700 disabled:opacity-50"
                  disabled={replaying === selected.id}
                  onClick={() => replay(selected)}
                  title="Replay this request and save a new record"
                >
                  {replaying === selected.id ? <Loader2 className="w-3 h-3 animate-spin" /> : <Play className="w-3 h-3" />}
                  Replay
                </button>
              </div>

              <div className="flex border-b border-gray-800 bg-gray-900 text-[11px]">
                {(['request', 'response', 'raw'] as const).map((tab) => (
                  <button
                    key={tab}
                    className={`px-3 py-1 border-r border-gray-800 ${
                      detailTab === tab ? 'text-purple-300 bg-gray-800' : 'text-gray-400 hover:text-gray-200'
                    }`}
                    onClick={() => setDetailTab(tab)}
                  >
                    {tab[0].toUpperCase() + tab.slice(1)}
                  </button>
                ))}
                <div className="flex-1" />
                <span className="px-2 py-1 text-gray-500 font-mono">
                  {selected.response_http_version || selected.http_version || 'HTTP/1.1'}
                </span>
              </div>

              <div className="flex-1 overflow-auto">
                {detailTab === 'request' && (
                  <>
                    <div className="px-2 py-1 text-[11px] text-gray-500 border-b border-gray-800">Headers</div>
                    <HeaderTable headers={selected.request_headers} />
                    <div className="px-2 py-1 text-[11px] text-gray-500 border-b border-gray-800">Body</div>
                    <pre className="text-xs font-mono text-gray-300 p-2 whitespace-pre-wrap break-all">
                      {selected.request_body || '(empty)'}
                    </pre>
                  </>
                )}
                {detailTab === 'response' && (
                  <>
                    <div className="px-2 py-1 text-[11px] text-gray-500 border-b border-gray-800">Headers</div>
                    <HeaderTable headers={selected.response_headers} />
                    <div className="px-2 py-1 text-[11px] text-gray-500 border-b border-gray-800">Body</div>
                    <pre className="text-xs font-mono text-gray-300 p-2 whitespace-pre-wrap break-all">
                      {selected.response_body || '(empty)'}
                    </pre>
                  </>
                )}
                {detailTab === 'raw' && (
                  <pre className="text-xs font-mono text-gray-300 p-2 whitespace-pre-wrap break-all">
                    {selected.raw_request || headersText(selected.request_headers)}
                    {'\n\n--- RESPONSE ---\n\n'}
                    {selected.raw_response || selected.response_body || ''}
                  </pre>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
