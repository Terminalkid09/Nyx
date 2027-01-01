import { useEffect, useMemo, useState } from 'react'
import { Info, X, FileText, ShieldCheck } from 'lucide-react'
import {
  fetchWordlistCatalog,
  previewWordlist,
  type WordlistEntry,
  type WordlistPreview,
} from '../../api/endpoints/wordlists'

interface Props {
  value: string
  onChange: (path: string) => void
  allowCustomPath?: boolean
  compact?: boolean
}

/**
 * Shared picker for every payload surface (Intruder, Content Discovery,
 * Scanner). The catalog carries line counts, category, source and license so
 * operators can choose consciously instead of guessing from a filename.
 */
export function WordlistSelect({ value, onChange, allowCustomPath = true, compact = false }: Props) {
  const [items, setItems] = useState<WordlistEntry[]>([])
  const [error, setError] = useState('')
  const [preview, setPreview] = useState<WordlistPreview | null>(null)
  const [previewLoading, setPreviewLoading] = useState(false)

  useEffect(() => {
    fetchWordlistCatalog().then(setItems).catch((err) => {
      setError(err.response?.data?.detail || err.message)
    })
  }, [])

  const groups = useMemo(() => {
    const map = new Map<string, WordlistEntry[]>()
    for (const item of items) {
      const list = map.get(item.category) || []
      list.push(item)
      map.set(item.category, list)
    }
    return Array.from(map.entries())
  }, [items])

  const selected = items.find((item) => item.path === value)

  const openPreview = async () => {
    if (!value) return
    setPreviewLoading(true)
    try {
      setPreview(await previewWordlist(value))
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message)
    } finally {
      setPreviewLoading(false)
    }
  }

  return (
    <div className="space-y-1">
      <div className="flex gap-1">
        <select
          className={`flex-1 bg-gray-800 border border-gray-700 rounded text-xs text-gray-200 ${
            compact ? 'px-1 py-0.5' : 'px-2 py-1'
          }`}
          value={items.some((item) => item.path === value) ? value : ''}
          onChange={(event) => {
            if (event.target.value) onChange(event.target.value)
          }}
        >
          <option value="">Select a wordlist...</option>
          {groups.map(([category, entries]) => (
            <optgroup key={category} label={category}>
              {entries.map((item) => (
                <option key={item.path} value={item.path}>
                  {item.name} · {item.lines.toLocaleString()} lines{item.license ? ` · ${item.license}` : ''}
                </option>
              ))}
            </optgroup>
          ))}
        </select>
        <button
          type="button"
          onClick={openPreview}
          disabled={!value || previewLoading}
          title="Preview wordlist"
          className="px-1.5 rounded border border-gray-700 text-gray-400 hover:text-gray-200 disabled:opacity-40"
        >
          <Info size={12} />
        </button>
      </div>
      {allowCustomPath && (
        <input
          className={`w-full bg-gray-800 border border-gray-600 rounded text-xs text-gray-400 placeholder:text-gray-600 ${
            compact ? 'px-1 py-0.5' : 'px-2 py-1'
          }`}
          placeholder="Or paste absolute path: C:\\wordlists\\my.txt"
          value={selected ? '' : value}
          onChange={(event) => event.target.value && onChange(event.target.value)}
        />
      )}
      {selected && !compact && (
        <div className="text-[10px] text-gray-500 flex flex-wrap gap-x-3 gap-y-0.5">
          <span>{selected.category}</span>
          <span>{selected.lines.toLocaleString()} payloads</span>
          <span>{selected.source}</span>
          {selected.license && <span className="flex items-center gap-0.5"><ShieldCheck size={9} /> {selected.license}</span>}
        </div>
      )}
      {error && <div className="text-[10px] text-red-400">{error}</div>}

      {preview && (
        <div className="fixed inset-0 z-[70] flex items-center justify-center bg-black/60">
          <div className="bg-gray-900 border border-gray-700 rounded-lg shadow-xl w-full max-w-lg mx-4">
            <div className="flex items-center justify-between px-4 py-3 border-b border-gray-800">
              <div className="flex items-center gap-2 text-sm text-gray-200">
                <FileText size={14} /> {preview.name}
                <span className="text-xs text-gray-500">{preview.lines.toLocaleString()} lines</span>
              </div>
              <button onClick={() => setPreview(null)} className="text-gray-400 hover:text-gray-200">
                <X size={16} />
              </button>
            </div>
            <div className="p-3 max-h-80 overflow-auto bg-gray-950 rounded-b-lg">
              <table className="w-full text-[11px] font-mono">
                <tbody>
                  {preview.preview.map((row) => (
                    <tr key={row.line}>
                      <td className="text-right text-gray-600 pr-3 select-none w-10">{row.line}</td>
                      <td className="text-gray-200 break-all">{row.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
