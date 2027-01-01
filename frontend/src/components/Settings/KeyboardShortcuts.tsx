import { useRef, useState } from 'react'
import { Keyboard, RotateCcw, AlertTriangle } from 'lucide-react'
import {
  SHORTCUTS,
  chordFromEvent,
  defaultShortcuts,
  findConflict,
  loadShortcuts,
  saveShortcuts,
  type ShortcutId,
  type ShortcutMap,
} from '../Layout/shortcuts'

export function KeyboardShortcuts() {
  const [shortcuts, setShortcuts] = useState<ShortcutMap>(() => loadShortcuts())
  const [recording, setRecording] = useState<ShortcutId | null>(null)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState('')
  const inputRef = useRef<HTMLInputElement>(null)

  const begin = (id: ShortcutId) => {
    setRecording(id)
    setError('')
    setSaved('')
    setTimeout(() => inputRef.current?.focus(), 0)
  }

  const assign = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (!recording) return
    if (event.key === 'Escape') {
      setRecording(null)
      return
    }
    const chord = chordFromEvent(event)
    if (!chord) return
    event.preventDefault()
    const conflict = findConflict(shortcuts, recording, chord)
    if (conflict) {
      const other = SHORTCUTS.find((item) => item.id === conflict)
      setError(`${chord} is already assigned to ${other?.label || conflict}.`)
      return
    }
    const next = { ...shortcuts, [recording]: chord }
    setShortcuts(next)
    saveShortcuts(next)
    setRecording(null)
    setError('')
    setSaved('Saved')
  }

  const reset = () => {
    const next = defaultShortcuts()
    setShortcuts(next)
    saveShortcuts(next)
    setRecording(null)
    setError('')
    setSaved('Defaults restored')
  }

  return (
    <div className="bg-gray-900 border border-gray-800 rounded-lg p-5 space-y-4">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Keyboard className="w-4 h-4 text-purple-400" />
          <h2 className="text-sm font-semibold text-gray-300">Keyboard shortcuts</h2>
        </div>
        <button
          onClick={reset}
          className="flex items-center gap-1.5 rounded border border-gray-700 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-800"
        >
          <RotateCcw size={12} /> Reset defaults
        </button>
      </div>
      <p className="text-xs text-gray-500">
        Eight global actions. Chords need at least one modifier; conflicts are rejected.
        Text fields keep normal typing except for the palette and this page.
      </p>
      {error && (
        <div role="alert" className="flex items-center gap-2 rounded border border-red-500/30 bg-red-500/10 p-2 text-xs text-red-300">
          <AlertTriangle size={13} /> {error}
        </div>
      )}
      {saved && <p className="text-xs text-green-400" role="status">{saved}</p>}
      <div className="divide-y divide-gray-800">
        {SHORTCUTS.map((item) => (
          <div key={item.id} className="flex items-center gap-3 py-2.5">
            <div className="min-w-0 flex-1">
              <div className="text-xs text-gray-200">{item.label}</div>
              <div className="text-[10px] text-gray-500">{item.description}</div>
            </div>
            {recording === item.id ? (
              <input
                ref={inputRef}
                readOnly
                value="Press a chord…"
                aria-label={`Set ${item.label} shortcut`}
                onKeyDown={assign}
                onBlur={() => setRecording(null)}
                className="w-40 rounded border border-purple-600 bg-gray-800 px-2 py-1 text-center text-[11px] text-purple-200 outline-none"
              />
            ) : (
              <button
                onClick={() => begin(item.id)}
                className="rounded border border-gray-700 bg-gray-950 px-2 py-1 font-mono text-[11px] text-gray-300 hover:border-purple-600"
                aria-label={`Change ${item.label} shortcut`}
              >
                {shortcuts[item.id]}
              </button>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}
