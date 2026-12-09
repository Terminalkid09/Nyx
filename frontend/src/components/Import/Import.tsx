import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Loader2, Upload } from 'lucide-react'

import { apiClient } from '../../api/client'
import { useSessionStore } from '../../store/useSessionStore'

type ImportFormat = 'burp' | 'zap' | 'openapi'

interface ImportResult {
  format: string
  imported: number
  skipped: number
  session_id: string
  job_id?: string | null
  base_url?: string | null
  endpoints?: { method: string; path: string }[]
  title?: string | null
}

const FORMATS: {
  id: ImportFormat
  label: string
  accept: string
  contentType: string
  hint: string
}[] = [
  {
    id: 'burp',
    label: 'Burp Suite XML',
    accept: '.xml',
    contentType: 'application/xml',
    hint: 'Proxy → Export → Items as XML',
  },
  {
    id: 'zap',
    label: 'ZAP session / HAR',
    accept: '.json,.har',
    contentType: 'application/json',
    hint: 'ZAP JSON session export or browser HAR',
  },
  {
    id: 'openapi',
    label: 'OpenAPI / Swagger',
    accept: '.json,.yaml,.yml',
    contentType: 'application/json',
    hint: 'JSON or YAML; imported as an endpoint inventory',
  },
]

function detectFormat(name: string, text: string): ImportFormat {
  const lower = name.toLowerCase()
  if (lower.endsWith('.xml') || /<items[\s>]/i.test(text.slice(0, 2000))) return 'burp'
  if (/["'](openapi|swagger)["']\s*:/.test(text.slice(0, 4000)) || /^openapi\s*:/m.test(text.slice(0, 4000))) {
    return 'openapi'
  }
  if (lower.endsWith('.har') || text.slice(0, 2000).includes('"log"')) return 'zap'
  return 'zap'
}

export function ImportPage() {
  const navigate = useNavigate()
  const activeSessionId = useSessionStore((s) => s.activeSessionId)
  const [format, setFormat] = useState<ImportFormat>('burp')
  const [content, setContent] = useState('')
  const [fileName, setFileName] = useState('')
  const [targetUrl, setTargetUrl] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<ImportResult | null>(null)

  const selected = FORMATS.find((f) => f.id === format) || FORMATS[0]

  const onFile = async (file: File | undefined) => {
    setError('')
    setResult(null)
    if (!file) return
    if (file.size > 50 * 1024 * 1024) {
      setError('File exceeds the 50 MB import limit.')
      return
    }
    const text = await file.text()
    const detected = detectFormat(file.name, text)
    setFormat(detected)
    setContent(text)
    setFileName(file.name)
  }

  const runImport = async () => {
    if (!content) {
      setError('Choose a file first.')
      return
    }
    setLoading(true)
    setError('')
    setResult(null)
    try {
      const params = new URLSearchParams()
      if (activeSessionId) params.set('session_id', activeSessionId)
      if (format === 'openapi' && targetUrl.trim()) params.set('target_url', targetUrl.trim())
      const contentType =
        format === 'openapi' && /\.ya?ml$/i.test(fileName)
          ? 'application/yaml'
          : selected.contentType
      const { data } = await apiClient.post<ImportResult>(
        `/api/import/${format}?${params.toString()}`,
        content,
        { headers: { 'Content-Type': contentType } },
      )
      setResult(data)
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="flex flex-col h-full">
      <div className="p-2 border-b border-gray-800 text-sm font-medium text-gray-300">Import</div>
      <div className="flex-1 overflow-auto p-4 space-y-4 max-w-3xl">
        <p className="text-xs text-gray-500">
          Import captures from Burp or ZAP into the proxy history, or load an OpenAPI contract as an
          endpoint inventory. Files are parsed locally and never sent to a third party.
        </p>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          {FORMATS.map((f) => (
            <button
              key={f.id}
              onClick={() => { setFormat(f.id); setResult(null); setError('') }}
              className={`text-left rounded border p-2 transition-colors ${
                format === f.id
                  ? 'border-purple-600/60 bg-purple-600/10 text-purple-200'
                  : 'border-gray-800 bg-gray-900 text-gray-300 hover:border-gray-700'
              }`}
            >
              <div className="text-xs font-medium">{f.label}</div>
              <div className="text-[10px] text-gray-500 mt-1">{f.hint}</div>
            </button>
          ))}
        </div>

        <label className="flex items-center gap-2 text-xs text-gray-300 cursor-pointer">
          <Upload size={13} className="text-gray-500" />
          <span className="bg-gray-800 border border-gray-700 rounded px-2 py-1 hover:border-gray-600">
            Choose file
          </span>
          <input
            type="file"
            accept={selected.accept}
            className="hidden"
            onChange={(e) => void onFile(e.target.files?.[0])}
          />
          <span className="text-gray-500 truncate">{fileName || 'No file selected'}</span>
        </label>

        {format === 'openapi' && (
          <div>
            <label className="text-xs text-gray-500 block mb-1">
              Target URL (optional, for relative server URLs)
            </label>
            <input
              className="w-full bg-gray-800 border border-gray-700 rounded px-2 py-1 text-xs text-gray-200 font-mono"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://target.example"
            />
          </div>
        )}

        <button
          className="bg-purple-600 hover:bg-purple-700 px-3 py-1.5 rounded text-xs font-medium disabled:opacity-50"
          onClick={runImport}
          disabled={loading || !content}
        >
          {loading ? <Loader2 size={12} className="inline animate-spin mr-1" /> : null}
          {loading ? 'Importing...' : `Import ${selected.label}`}
        </button>

        {error && <div className="text-red-400 text-xs">{error}</div>}

        {result && (
          <div className="bg-gray-900 border border-gray-800 rounded p-3 space-y-1 text-xs">
            <div className="text-green-400 font-medium">
              Imported {result.imported} item{result.imported === 1 ? '' : 's'}
              {result.skipped > 0 ? ` · ${result.skipped} skipped` : ''}
            </div>
            {result.title && <div className="text-gray-400">Contract: {result.title}</div>}
            {result.base_url && <div className="text-gray-400">Base URL: {result.base_url}</div>}
            {result.job_id && <div className="text-gray-500">Inventory job: {result.job_id}</div>}
            {result.endpoints && result.endpoints.length > 0 && (
              <div className="text-gray-500">
                First endpoints: {result.endpoints.slice(0, 5).map((e) => `${e.method} ${e.path}`).join(', ')}
              </div>
            )}
            <div className="pt-1">
              <button
                className="text-purple-300 hover:text-purple-200"
                onClick={() => navigate(result.format === 'openapi' ? '/content-discovery' : '/proxy')}
              >
                {result.format === 'openapi' ? 'Open Discovery' : 'Open Proxy history'}
              </button>
              {result.format !== 'openapi' && (
                <span className="text-gray-600 ml-2">Reload the page if the table is already open.</span>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
