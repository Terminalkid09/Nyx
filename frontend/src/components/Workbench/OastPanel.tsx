import { useCallback, useEffect, useState } from 'react'
import { Copy, Loader2, Radio, RefreshCw, Sparkles, X } from 'lucide-react'
import {
  fetchOastInteractions,
  generateOastToken,
  type OastInteraction,
  type OastToken,
} from '../../api/endpoints/collaborator'

interface OastPanelProps {
  onUse?: (payload: string) => void
  onClose?: () => void
}

const PAYLOADS: { key: keyof OastToken; label: string; hint: string }[] = [
  { key: 'http_payload', label: 'HTTP', hint: 'SSRF / webhook callback' },
  { key: 'dns_payload', label: 'DNS', hint: 'Blind DNS lookup' },
  { key: 'ssrf_payload', label: 'SSRF', hint: 'Server-side fetch' },
  { key: 'log4shell_payload', label: 'JNDI', hint: 'Log4Shell style lookup' },
]

function formatTime(value: string): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleTimeString([], { hour12: false })
}

export function OastPanel({ onUse, onClose }: OastPanelProps) {
  const [token, setToken] = useState<OastToken | null>(null)
  const [interactions, setInteractions] = useState<OastInteraction[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState('')

  const generate = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const next = await generateOastToken()
      setToken(next)
      setInteractions([])
    } catch (err: any) {
      setError(err?.response?.data?.detail || err?.message || 'Could not create an OAST payload')
    } finally {
      setLoading(false)
    }
  }, [])

  const refresh = useCallback(async (silent = false) => {
    if (!token) return
    if (!silent) setError('')
    try {
      setInteractions(await fetchOastInteractions(token.token))
    } catch (err: any) {
      if (!silent) {
        setError(err?.response?.data?.detail || err?.message || 'Could not load interactions')
      }
    }
  }, [token])

  useEffect(() => {
    if (!token) return
    refresh(true)
    const timer = window.setInterval(() => { if (!document.hidden) refresh(true) }, 10000)
    return () => window.clearInterval(timer)
  }, [refresh, token])

  const copy = useCallback(async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(label)
      window.setTimeout(() => setCopied(''), 1400)
    } catch {
      setError('Clipboard access was denied. Select the payload manually.')
    }
  }, [])

  return (
    <div className="border-b border-gray-800 bg-gray-900">
      <div className="flex items-center gap-2 px-2 py-1 text-[11px] border-b border-gray-800/70">
        <Radio className={`w-3 h-3 ${token ? 'text-emerald-400' : 'text-gray-500'}`} />
        <span className="font-medium text-gray-300">OAST</span>
        <span className="text-gray-500 truncate">
          {token ? `${token.subdomain} · ${interactions.length} interaction${interactions.length === 1 ? '' : 's'}` : 'Blind SSRF, DNS and Log4Shell callbacks'}
        </span>
        <div className="flex-1" />
        <button
          className="flex items-center gap-1 px-1.5 py-0.5 rounded border border-purple-700/60 bg-purple-600/20 text-purple-200 hover:bg-purple-600/30 disabled:opacity-50"
          onClick={generate}
          disabled={loading}
        >
          {loading ? <Loader2 className="w-3 h-3 animate-spin" /> : <Sparkles className="w-3 h-3" />}
          {token ? 'New payload' : 'Generate payload'}
        </button>
        {token && (
          <button
            className="p-1 rounded text-gray-500 hover:text-gray-200 hover:bg-gray-800"
            onClick={() => refresh()}
            title="Refresh interactions"
            aria-label="Refresh OAST interactions"
          >
            <RefreshCw className="w-3 h-3" />
          </button>
        )}
        {onClose && (
          <button
            className="p-1 rounded text-gray-500 hover:text-gray-200 hover:bg-gray-800"
            onClick={onClose}
            aria-label="Close OAST panel"
          >
            <X className="w-3 h-3" />
          </button>
        )}
      </div>

      {error && <div role="alert" className="px-2 py-1 text-[11px] text-red-300 bg-red-900/20">{error}</div>}

      {token && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-1 px-2 py-1.5">
          {PAYLOADS.map(({ key, label, hint }) => {
            const value = String(token[key])
            return (
              <div key={key} className="flex items-center gap-1 min-w-0 bg-gray-950/70 border border-gray-800 rounded px-1.5 py-1">
                <span className="text-[9px] font-bold text-purple-300 w-9 shrink-0">{label}</span>
                <span className="text-[10px] font-mono text-gray-400 truncate flex-1" title={value}>{value}</span>
                <span className="text-[9px] text-gray-600 hidden lg:block">{hint}</span>
                <button
                  className="p-0.5 rounded text-gray-500 hover:text-gray-200 hover:bg-gray-800 shrink-0"
                  onClick={() => copy(label, value)}
                  title={`Copy ${label} payload`}
                  aria-label={`Copy ${label} payload`}
                >
                  <Copy className="w-3 h-3" />
                </button>
                {onUse && (
                  <button
                    className="px-1 py-0.5 rounded text-[9px] border border-gray-700 text-gray-300 hover:bg-gray-800 shrink-0"
                    onClick={() => onUse(value)}
                    title={`Insert ${label} payload into the request`}
                  >
                    Use
                  </button>
                )}
                {copied === label && <span className="text-[9px] text-emerald-400">copied</span>}
              </div>
            )
          })}
        </div>
      )}

      {token && interactions.length > 0 && (
        <div className="max-h-28 overflow-auto border-t border-gray-800/70">
          {interactions.map((interaction) => (
            <div key={interaction.id} className="flex items-center gap-2 px-2 py-0.5 text-[10px] border-b border-gray-900/70">
              <span className="text-emerald-400 font-bold uppercase w-10 shrink-0">{interaction.interaction_type}</span>
              <span className="font-mono text-gray-500 shrink-0">{interaction.source_ip}</span>
              <span className="font-mono text-gray-400 truncate flex-1" title={interaction.url || interaction.raw_payload || ''}>
                {interaction.method ? `${interaction.method} ` : ''}
                {interaction.url || interaction.raw_payload || 'callback received'}
              </span>
              <span className="text-gray-600 font-mono shrink-0">{formatTime(interaction.received_at)}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
