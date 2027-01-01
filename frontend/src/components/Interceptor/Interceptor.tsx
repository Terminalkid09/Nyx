import { useState, useEffect } from 'react'
import { PauseCircle, PlayCircle, Forward, XCircle, Plus, Trash2 } from 'lucide-react'
import {
  fetchInterceptorStatus,
  fetchInterceptorRules,
  createInterceptorRule,
  updateInterceptorRule,
  deleteInterceptorRule,
  toggleInterceptor,
  fetchPausedItems,
  forwardItem,
  dropItem,
  forwardAll,
  dropAll,
  fetchWebSocketIntercept,
  setWebSocketIntercept,
} from '../../api/endpoints/interceptor'
import { InterceptorRule, InterceptedItem } from '../../types'

export function Interceptor() {
  const [enabled, setEnabled] = useState(false)
  const [wsEnabled, setWsEnabled] = useState(false)
  const [wsPattern, setWsPattern] = useState('')
  const [wsPatternDraft, setWsPatternDraft] = useState('')
  const [pausedItems, setPausedItems] = useState<InterceptedItem[]>([])
  const [rules, setRules] = useState<InterceptorRule[]>([])
  const [loading, setLoading] = useState(true)
  const [selectedItem, setSelectedItem] = useState<InterceptedItem | null>(null)
  const [editMethod, setEditMethod] = useState('')
  const [editUrl, setEditUrl] = useState('')
  const [editStatus, setEditStatus] = useState('')
  const [showDiff, setShowDiff] = useState(false)
  const [editHeaders, setEditHeaders] = useState('')
  const [editBody, setEditBody] = useState('')
  const [showAddRule, setShowAddRule] = useState(false)
  const [newRule, setNewRule] = useState<Partial<InterceptorRule>>({
    name: '',
    scope: 'request',
    match_type: 'header',
    match_pattern: '',
    is_regex: false,
    enabled: true,
    order: 0,
    intercept_on_match: true,
  })
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null)
  const [editRule, setEditRule] = useState<Partial<InterceptorRule>>({})
  const [error, setError] = useState('')

  const loadData = () => {
    setLoading(true)
    setError('')
    Promise.all([
      fetchInterceptorStatus(),
      fetchPausedItems(),
      fetchInterceptorRules(),
      fetchWebSocketIntercept(),
    ]).then(([status, items, fetchedRules, ws]) => {
      setEnabled(status.enabled)
      setPausedItems(items)
      setRules(fetchedRules)
      setWsEnabled(ws.enabled)
      setWsPattern(ws.url_pattern || '')
      setWsPatternDraft((current) => current || ws.url_pattern || '')
      setLoading(false)
    }).catch((err: any) => {
      setError(err.response?.data?.detail || err.message)
      setLoading(false)
    })
  }

  useEffect(() => {
    loadData()
    const interval = setInterval(() => { if (!document.hidden) loadData() }, 5000)
    return () => clearInterval(interval)
  }, [])

  const handleToggleInterceptor = async () => {
    try {
      const { enabled: newState } = await toggleInterceptor()
      setEnabled(newState)
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  const applyWebSocketSettings = async (nextEnabled: boolean, pattern: string) => {
    try {
      const updated = await setWebSocketIntercept(nextEnabled, pattern)
      setWsEnabled(updated.enabled)
      setWsPattern(updated.url_pattern || '')
      setWsPatternDraft(updated.url_pattern || '')
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  const handleForward = async (item: InterceptedItem) => {
    try {
      const mods: any = {}
      if (item.kind === 'websocket') {
        if (selectedItem?.id === item.id) mods.body = editBody
        await forwardItem(item.id, mods)
        setPausedItems((prev) => prev.filter((i) => i.id !== item.id))
        if (selectedItem?.id === item.id) setSelectedItem(null)
        return
      }
      const isResponse = item.direction === 'response'
      if (!isResponse && editMethod && selectedItem?.id === item.id) mods.method = editMethod
      if (!isResponse && editUrl && selectedItem?.id === item.id) mods.url = editUrl
      if (isResponse && editStatus && selectedItem?.id === item.id) {
        const parsed = Number(editStatus)
        if (Number.isFinite(parsed)) mods.status = parsed
      }
      if (selectedItem?.id === item.id && editHeaders.trim()) {
        try { mods.headers = JSON.parse(editHeaders) } catch {}
      }
      if (selectedItem?.id === item.id) {
        mods.body = editBody
      }
      await forwardItem(item.id, mods)
      setPausedItems((prev) => prev.filter((i) => i.id !== item.id))
      if (selectedItem?.id === item.id) setSelectedItem(null)
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  const handleDrop = async (item: InterceptedItem) => {
    try {
      await dropItem(item.id)
      setPausedItems((prev) => prev.filter((i) => i.id !== item.id))
      if (selectedItem?.id === item.id) setSelectedItem(null)
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  const selectItem = (item: InterceptedItem) => {
    setSelectedItem(item)
    setShowDiff(false)
    setEditMethod(item.modified_method || item.method || '')
    setEditUrl(item.modified_url || item.url || '')
    setEditStatus(String(item.modified_status ?? item.status_code ?? ''))
    const isResponse = item.direction === 'response'
    const baseHeaders = item.modified_headers || (isResponse ? item.response_headers : item.headers) || {}
    if (Object.keys(baseHeaders).length) setEditHeaders(JSON.stringify(baseHeaders, null, 2))
    else setEditHeaders('')
    const baseBody = item.modified_body ?? (isResponse ? item.response_body : item.body) ?? ''
    setEditBody(baseBody)
  }

  const handleForwardAll = async () => {
    try {
      await forwardAll()
      setPausedItems([])
      setSelectedItem(null)
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  const handleDropAll = async () => {
    try {
      await dropAll()
      setPausedItems([])
      setSelectedItem(null)
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  const handleAddRule = async () => {
    if (!newRule.name || !newRule.match_pattern) return
    try {
      const created = await createInterceptorRule(newRule)
      setRules((prev) => [...prev, created])
      setShowAddRule(false)
      setNewRule({ name: '', scope: 'request', match_type: 'header', match_pattern: '', is_regex: false, enabled: true, order: 0, intercept_on_match: true })
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  const startEditRule = (rule: InterceptorRule) => {
    setEditingRuleId(rule.id)
    setEditRule({ ...rule })
  }

  const saveEditRule = async () => {
    if (!editingRuleId || !editRule.name) return
    try {
      const updated = await updateInterceptorRule(editingRuleId, editRule)
      setRules((prev) => prev.map((r) => r.id === editingRuleId ? updated : r))
      setEditingRuleId(null)
      setEditRule({})
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  const cancelEditRule = () => {
    setEditingRuleId(null)
    setEditRule({})
  }

  const handleDeleteRule = async (id: string) => {
    try {
      await deleteInterceptorRule(id)
      setRules((prev) => prev.filter((r) => r.id !== id))
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  const toggleRuleEnabled = async (rule: InterceptorRule) => {
    try {
      const updated = await updateInterceptorRule(rule.id, { enabled: !rule.enabled })
      setRules((prev) => prev.map((r) => r.id === rule.id ? updated : r))
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  return (
    <div className="flex flex-col h-full">
      <div className="p-2 border-b border-gray-800 text-sm font-medium text-gray-300 flex items-center gap-2">
        <PauseCircle size={16} />
        <span>Interceptor</span>
      </div>
      <div className="flex-1 overflow-auto p-4 space-y-4">
        {error && <div className="text-xs text-red-400 bg-red-400/10 rounded p-2">{error}</div>}

        <div className="flex flex-wrap items-center gap-3 bg-gray-900 border border-gray-800 rounded p-3">
          <span className="text-xs text-gray-300">Intercept</span>
          <button
            onClick={handleToggleInterceptor}
            className={`relative w-10 h-5 rounded-full transition-colors overflow-hidden ${
              enabled ? 'bg-green-600' : 'bg-gray-700'
            }`}
          >
            <span
              className={`absolute top-0.5 left-0.5 w-4 h-4 rounded-full bg-white transition-transform ${
                enabled ? 'translate-x-5' : 'translate-x-0'
              }`}
            />
          </button>
          <span className={`text-xs font-medium ${enabled ? 'text-green-400' : 'text-gray-500'}`}>
            {enabled ? 'On' : 'Off'}
          </span>
          <span className="text-xs text-gray-500 ml-auto">
            {pausedItems.length} paused
          </span>
          <button
            onClick={handleForwardAll}
            disabled={pausedItems.length === 0}
            className="px-2 py-1 rounded text-[10px] border border-emerald-700/50 text-emerald-300 hover:bg-emerald-900/20 disabled:opacity-40"
          >
            Forward all
          </button>
          <button
            onClick={handleDropAll}
            disabled={pausedItems.length === 0}
            className="px-2 py-1 rounded text-[10px] border border-red-700/50 text-red-300 hover:bg-red-900/20 disabled:opacity-40"
          >
            Drop all
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3 bg-gray-900 border border-gray-800 rounded p-3">
          <span className="text-xs text-gray-300">WebSocket frames</span>
          <button
            onClick={() => applyWebSocketSettings(!wsEnabled, wsPattern)}
            className={`relative w-10 h-5 rounded-full transition-colors overflow-hidden ${
              wsEnabled ? 'bg-cyan-600' : 'bg-gray-700'
            }`}
            aria-label="Intercept WebSocket frames"
            aria-pressed={wsEnabled}
          >
            <span
              className={`absolute top-0.5 left-0.5 w-4 h-4 rounded-full bg-white transition-transform ${
                wsEnabled ? 'translate-x-5' : 'translate-x-0'
              }`}
            />
          </button>
          <span className={`text-xs font-medium ${wsEnabled ? 'text-cyan-300' : 'text-gray-500'}`}>
            {wsEnabled ? 'Pausing frames' : 'Passthrough'}
          </span>
          <input
            className="flex-1 min-w-48 bg-gray-950 border border-gray-800 rounded px-2 py-1 text-xs font-mono text-gray-300"
            value={wsPatternDraft}
            onChange={(e) => setWsPatternDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') applyWebSocketSettings(wsEnabled, wsPatternDraft)
            }}
            placeholder="URL regex (empty = every WebSocket)"
            aria-label="WebSocket URL pattern"
          />
          <button
            onClick={() => applyWebSocketSettings(wsEnabled, wsPatternDraft)}
            className="px-2 py-1 rounded text-[10px] border border-cyan-700/50 text-cyan-300 hover:bg-cyan-900/20"
          >
            Apply pattern
          </button>
        </div>

        <div>
          <div className="text-xs font-medium text-gray-400 mb-1 flex items-center gap-2">
            <PlayCircle size={14} />
            Paused Items
          </div>
          {loading ? (
            <div className="text-xs text-gray-500">Loading...</div>
          ) : pausedItems.length === 0 ? (
            <div className="text-xs text-gray-500">No paused items.</div>
          ) : (
            <div className="bg-gray-900 border border-gray-800 rounded overflow-hidden">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-gray-800 text-gray-500">
                    <th className="text-left px-3 py-2 font-medium">Direction</th>
                    <th className="text-left px-3 py-2 font-medium">Method</th>
                    <th className="text-left px-3 py-2 font-medium">URL</th>
                    <th className="text-left px-3 py-2 font-medium">Status</th>
                    <th className="text-right px-3 py-2 font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {pausedItems.map((item) => (
                    <tr
                      key={item.id}
                      className={`border-b border-gray-800 cursor-pointer hover:bg-gray-800 ${
                        selectedItem?.id === item.id ? 'bg-gray-800' : ''
                      }`}
                      onClick={() => selectItem(item)}
                    >
                      <td className="px-3 py-2">
                        <span className={`text-xs font-medium ${
                          item.kind === 'websocket'
                            ? 'text-cyan-300'
                            : item.direction === 'request'
                              ? 'text-blue-400'
                              : 'text-green-400'
                        }`}>
                          {item.direction}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-mono text-purple-400">{item.method || item.modified_method || '…'}</td>
                      <td className="px-3 py-2 text-gray-300 truncate max-w-xs">{item.url || item.modified_url || '…'}</td>
                      <td className="px-3 py-2 text-gray-400">{item.status}</td>
                      <td className="px-3 py-2 text-right">
                        <div className="flex items-center justify-end gap-1">
                          <button
                            onClick={(e) => { e.stopPropagation(); handleForward(item) }}
                            className="p-1 text-green-400 hover:text-green-300"
                            title="Forward"
                          >
                            <Forward size={14} />
                          </button>
                          <button
                            onClick={(e) => { e.stopPropagation(); handleDrop(item) }}
                            className="p-1 text-red-400 hover:text-red-300"
                            title="Drop"
                          >
                            <XCircle size={14} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {selectedItem && (
          <div className="bg-gray-900 border border-gray-800 rounded p-3 space-y-2">
            <div className="text-xs font-medium text-gray-400 flex items-center gap-2">
              Modify Item
              {selectedItem.direction === 'response' && selectedItem.status_code != null && (
                <span className={`text-xs px-1.5 py-0.5 rounded ${
                  selectedItem.status_code >= 500 ? 'bg-red-500/20 text-red-400'
                  : selectedItem.status_code >= 400 ? 'bg-orange-500/20 text-orange-400'
                  : selectedItem.status_code >= 300 ? 'bg-blue-500/20 text-blue-400'
                  : 'bg-green-500/20 text-green-400'
                }`}>
                  {selectedItem.status_code}
                </span>
              )}
            </div>
            {selectedItem.kind === 'websocket' ? (
              <div className="space-y-2">
                <div className="grid grid-cols-4 gap-2">
                  <div className="col-span-3">
                    <label className="text-xs text-gray-500 block mb-1">URL</label>
                    <input
                      className="w-full bg-gray-950 border border-gray-800 rounded px-2 py-1 text-xs font-mono text-gray-500"
                      value={selectedItem.url || ''}
                      readOnly
                    />
                  </div>
                  <div>
                    <label className="text-xs text-gray-500 block mb-1">Frame</label>
                    <div className="text-xs font-mono text-cyan-300 py-1">
                      {selectedItem.is_binary ? 'binary/hex' : 'text'} · {selectedItem.payload_size ?? 0} B
                    </div>
                  </div>
                </div>
              </div>
            ) : selectedItem.direction === 'response' ? (
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="text-xs text-gray-500 block mb-1">Status</label>
                  <input
                    className="w-full bg-gray-950 border border-gray-800 rounded px-2 py-1 text-xs font-mono text-green-300"
                    value={editStatus}
                    onChange={(e) => setEditStatus(e.target.value.replace(/\D/g, '').slice(0, 3))}
                    inputMode="numeric"
                  />
                </div>
                <div className="col-span-2">
                  <label className="text-xs text-gray-500 block mb-1">URL</label>
                  <input
                    className="w-full bg-gray-950 border border-gray-800 rounded px-2 py-1 text-xs font-mono text-gray-500"
                    value={selectedItem.url || ''}
                    readOnly
                  />
                </div>
              </div>
            ) : (
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="text-xs text-gray-500 block mb-1">Method</label>
                  <input
                    className="w-full bg-gray-950 border border-gray-800 rounded px-2 py-1 text-xs font-mono text-purple-300"
                    value={editMethod}
                    onChange={(e) => setEditMethod(e.target.value)}
                  />
                </div>
                <div className="col-span-2">
                  <label className="text-xs text-gray-500 block mb-1">URL</label>
                  <input
                    className="w-full bg-gray-950 border border-gray-800 rounded px-2 py-1 text-xs font-mono text-gray-300"
                    value={editUrl}
                    onChange={(e) => setEditUrl(e.target.value)}
                  />
                </div>
              </div>
            )}
            {selectedItem.kind !== 'websocket' && (
              <div>
                <label className="text-xs text-gray-500 block mb-1">Headers (JSON)</label>
                <textarea
                  className="w-full h-28 bg-gray-950 border border-gray-800 rounded p-2 text-xs font-mono text-gray-300 resize-none"
                  value={editHeaders}
                  onChange={(e) => setEditHeaders(e.target.value)}
                  placeholder="{ &quot;Host&quot;: &quot;example.com&quot;, ... }"
                />
              </div>
            )}
            <div>
              <label className="text-xs text-gray-500 block mb-1">
                {selectedItem.kind === 'websocket' ? 'Frame payload' : 'Body'}
                {selectedItem.kind === 'websocket' && selectedItem.is_binary && (
                  <span className="text-cyan-400"> · hex only</span>
                )}
              </label>
              <textarea
                className="w-full h-28 bg-gray-950 border border-gray-800 rounded p-2 text-xs font-mono text-gray-300 resize-none"
                value={editBody}
                onChange={(e) => setEditBody(e.target.value)}
                placeholder={selectedItem.kind === 'websocket'
                  ? 'Frame content. Binary frames are edited as hexadecimal bytes.'
                  : 'Request/response body (empty if none). Automatically prefilled from the intercepted content.'}
              />
            </div>
            <div className="flex gap-2 items-center">
              <button
                onClick={() => handleForward(selectedItem)}
                className="bg-green-600 hover:bg-green-700 px-3 py-1 rounded text-xs font-medium flex items-center gap-1"
              >
                <Forward size={12} /> Forward
              </button>
              <button
                onClick={() => handleDrop(selectedItem)}
                className="bg-red-600 hover:bg-red-700 px-3 py-1 rounded text-xs font-medium flex items-center gap-1"
              >
                <XCircle size={12} /> Drop
              </button>
              <button
                onClick={() => setShowDiff((value) => !value)}
                className="px-2 py-1 rounded text-xs border border-gray-700 text-gray-300 hover:bg-gray-800"
              >
                {showDiff ? 'Hide diff' : 'Show diff'}
              </button>
            </div>
            {showDiff && (
              <div className="grid grid-cols-2 gap-2 text-[10px] font-mono">
                <div>
                  <div className="text-gray-500 mb-1">Original</div>
                  <pre className="bg-gray-950 border border-gray-800 rounded p-2 max-h-40 overflow-auto whitespace-pre-wrap break-all">
                    {selectedItem.kind === 'websocket'
                      ? `${selectedItem.direction} ${selectedItem.url || ''}\n\n${selectedItem.payload || ''}`
                      : selectedItem.direction === 'response'
                        ? `HTTP ${selectedItem.status_code ?? ''}\n${JSON.stringify(selectedItem.response_headers || {}, null, 2)}\n\n${selectedItem.response_body || ''}`
                        : `${selectedItem.method || ''} ${selectedItem.url || ''}\n${JSON.stringify(selectedItem.headers || {}, null, 2)}\n\n${selectedItem.body || ''}`}
                  </pre>
                </div>
                <div>
                  <div className="text-gray-500 mb-1">Edited</div>
                  <pre className="bg-gray-950 border border-gray-800 rounded p-2 max-h-40 overflow-auto whitespace-pre-wrap break-all">
                    {selectedItem.kind === 'websocket'
                      ? `${selectedItem.direction} ${selectedItem.url || ''}\n\n${editBody}`
                      : selectedItem.direction === 'response'
                        ? `HTTP ${editStatus || ''}\n${editHeaders}\n\n${editBody}`
                        : `${editMethod} ${editUrl}\n${editHeaders}\n\n${editBody}`}
                  </pre>
                </div>
              </div>
            )}
          </div>
        )}

        <div>
          <div className="flex items-center justify-between mb-1">
            <div className="text-xs font-medium text-gray-400 flex items-center gap-2">
              <PauseCircle size={14} />
              Interceptor Rules
            </div>
            <button
              onClick={() => setShowAddRule(!showAddRule)}
              className="flex items-center gap-1 text-xs text-purple-400 hover:text-purple-300"
            >
              <Plus size={14} /> Add Rule
            </button>
          </div>

          {showAddRule && (
            <div className="bg-gray-900 border border-gray-700 rounded p-3 mb-2 space-y-2">
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="text-xs text-gray-500 block mb-1">Name</label>
                  <input
                    className="w-full bg-gray-800 border border-gray-700 rounded px-2 py-1 text-xs text-gray-200"
                    value={newRule.name}
                    onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
                    placeholder="Rule name"
                  />
                </div>
                <div>
                  <label className="text-xs text-gray-500 block mb-1">Scope</label>
                  <select
                    className="w-full bg-gray-800 border border-gray-700 rounded px-2 py-1 text-xs text-gray-200"
                    value={newRule.scope}
                    onChange={(e) => setNewRule({ ...newRule, scope: e.target.value as 'request' | 'response' | 'both' })}
                  >
                    <option value="request">Request</option>
                    <option value="response">Response</option>
                    <option value="both">Both</option>
                  </select>
                </div>
                <div>
                  <label className="text-xs text-gray-500 block mb-1">Match Type</label>
                  <input
                    className="w-full bg-gray-800 border border-gray-700 rounded px-2 py-1 text-xs text-gray-200"
                    value={newRule.match_type || ''}
                    onChange={(e) => setNewRule({ ...newRule, match_type: e.target.value })}
                    placeholder="header, body, url..."
                  />
                </div>
                <div>
                  <label className="text-xs text-gray-500 block mb-1">Match Pattern</label>
                  <input
                    className="w-full bg-gray-800 border border-gray-700 rounded px-2 py-1 text-xs text-gray-200"
                    value={newRule.match_pattern || ''}
                    onChange={(e) => setNewRule({ ...newRule, match_pattern: e.target.value })}
                    placeholder="pattern"
                  />
                </div>
                <div>
                  <label className="text-xs text-gray-500 block mb-1">Order</label>
                  <input
                    type="number"
                    className="w-full bg-gray-800 border border-gray-700 rounded px-2 py-1 text-xs text-gray-200"
                    value={newRule.order ?? 0}
                    onChange={(e) => setNewRule({ ...newRule, order: Number(e.target.value) })}
                  />
                </div>
                <div className="flex items-end gap-4 pb-1">
                  <label className="flex items-center gap-2 text-xs text-gray-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={newRule.is_regex || false}
                      onChange={(e) => setNewRule({ ...newRule, is_regex: e.target.checked })}
                      className="accent-purple-500"
                    />
                    Regex
                  </label>
                  <label className="flex items-center gap-2 text-xs text-gray-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={newRule.intercept_on_match ?? true}
                      onChange={(e) => setNewRule({ ...newRule, intercept_on_match: e.target.checked })}
                      className="accent-purple-500"
                    />
                    Intercept
                  </label>
                </div>
              </div>
              <button
                onClick={handleAddRule}
                className="bg-purple-600 hover:bg-purple-700 px-3 py-1 rounded text-xs font-medium"
                disabled={!newRule.name || !newRule.match_pattern}
              >
                Create Rule
              </button>
            </div>
          )}

          <div className="bg-gray-900 border border-gray-800 rounded overflow-hidden">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-gray-800 text-gray-500">
                  <th className="text-left px-3 py-2 font-medium">Enabled</th>
                  <th className="text-left px-3 py-2 font-medium">Name</th>
                  <th className="text-left px-3 py-2 font-medium">Scope</th>
                  <th className="text-left px-3 py-2 font-medium">Match Type</th>
                  <th className="text-left px-3 py-2 font-medium">Match Pattern</th>
                  <th className="text-center px-3 py-2 font-medium">Regex</th>
                  <th className="text-center px-3 py-2 font-medium">Order</th>
                  <th className="text-right px-3 py-2 font-medium">Actions</th>
                </tr>
              </thead>
              <tbody>
                {rules.length === 0 && !showAddRule && (
                  <tr>
                    <td colSpan={8} className="px-3 py-4 text-center text-gray-500 text-xs">
                      No rules defined.
                    </td>
                  </tr>
                )}
                {rules.map((rule) => (
                  <tr key={rule.id} className="border-b border-gray-800 hover:bg-gray-800">
                    {editingRuleId === rule.id ? (
                      <>
                        <td className="px-3 py-2">
                          <button
                            onClick={() => setEditRule({ ...editRule, enabled: !editRule.enabled })}
                            className={`w-7 text-center rounded text-xs ${
                              editRule.enabled ? 'bg-green-600' : 'bg-gray-700'
                            }`}
                          >
                            {editRule.enabled ? 'ON' : 'OFF'}
                          </button>
                        </td>
                        <td className="px-3 py-2">
                          <input
                            className="w-24 bg-gray-800 border border-gray-700 rounded px-1 py-0.5 text-xs text-gray-200"
                            value={editRule.name || ''}
                            onChange={(e) => setEditRule({ ...editRule, name: e.target.value })}
                          />
                        </td>
                        <td className="px-3 py-2">
                          <select
                            className="bg-gray-800 border border-gray-700 rounded px-1 py-0.5 text-xs text-gray-200"
                            value={editRule.scope || 'request'}
                            onChange={(e) => setEditRule({ ...editRule, scope: e.target.value as any })}
                          >
                            <option value="request">request</option>
                            <option value="response">response</option>
                            <option value="both">both</option>
                          </select>
                        </td>
                        <td className="px-3 py-2">
                          <input
                            className="w-20 bg-gray-800 border border-gray-700 rounded px-1 py-0.5 text-xs text-gray-200"
                            value={editRule.match_type || ''}
                            onChange={(e) => setEditRule({ ...editRule, match_type: e.target.value })}
                          />
                        </td>
                        <td className="px-3 py-2">
                          <input
                            className="w-24 bg-gray-800 border border-gray-700 rounded px-1 py-0.5 text-xs text-gray-200"
                            value={editRule.match_pattern || ''}
                            onChange={(e) => setEditRule({ ...editRule, match_pattern: e.target.value })}
                          />
                        </td>
                        <td className="px-3 py-2 text-center">
                          <input
                            type="checkbox"
                            checked={editRule.is_regex || false}
                            onChange={(e) => setEditRule({ ...editRule, is_regex: e.target.checked })}
                            className="accent-purple-500"
                          />
                        </td>
                        <td className="px-3 py-2 text-center">
                          <input
                            type="number"
                            className="w-12 bg-gray-800 border border-gray-700 rounded px-1 py-0.5 text-xs text-gray-200 text-center"
                            value={editRule.order ?? 0}
                            onChange={(e) => setEditRule({ ...editRule, order: Number(e.target.value) })}
                          />
                        </td>
                        <td className="px-3 py-2 text-right">
                          <div className="flex items-center justify-end gap-1">
                            <button onClick={saveEditRule} className="text-green-400 hover:text-green-300 text-xs px-1">Save</button>
                            <button onClick={cancelEditRule} className="text-gray-500 hover:text-gray-400 text-xs px-1">Cancel</button>
                          </div>
                        </td>
                      </>
                    ) : (
                      <>
                        <td className="px-3 py-2">
                          <button
                            onClick={() => toggleRuleEnabled(rule)}
                            className={`w-7 text-center rounded text-xs ${
                              rule.enabled ? 'bg-green-600' : 'bg-gray-700'
                            }`}
                          >
                            {rule.enabled ? 'ON' : 'OFF'}
                          </button>
                        </td>
                        <td className="px-3 py-2 text-gray-300">{rule.name}</td>
                        <td className="px-3 py-2 text-gray-400">{rule.scope}</td>
                        <td className="px-3 py-2 text-gray-400">{rule.match_type || '—'}</td>
                        <td className="px-3 py-2 text-gray-400 font-mono truncate max-w-[120px]">{rule.match_pattern || '—'}</td>
                        <td className="px-3 py-2 text-center text-gray-400">{rule.is_regex ? '✓' : '—'}</td>
                        <td className="px-3 py-2 text-center text-gray-400">{rule.order}</td>
                        <td className="px-3 py-2 text-right">
                          <div className="flex items-center justify-end gap-1">
                            <button
                              onClick={() => startEditRule(rule)}
                              className="p-1 text-gray-400 hover:text-gray-300"
                              title="Edit"
                            >
                              <Forward size={12} />
                            </button>
                            <button
                              onClick={() => handleDeleteRule(rule.id)}
                              className="p-1 text-red-400 hover:text-red-300"
                              title="Delete"
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  )
}
