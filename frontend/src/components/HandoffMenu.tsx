import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ChevronDown, Send } from 'lucide-react'
import { HANDOFF_TOOLS, type RequestSeed } from '../utils/requestHandoff'

interface HandoffMenuProps {
  seed: RequestSeed
  compact?: boolean
  align?: 'left' | 'right'
  className?: string
}

/**
 * One "send request to..." control shared by history, triage and proxy rows.
 * Adding a destination here makes it available everywhere instead of growing
 * another copy of the same navigation handler.
 */
export function HandoffMenu({ seed, compact = false, align = 'right', className = '' }: HandoffMenuProps) {
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const root = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const close = (event: MouseEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', close)
    return () => document.removeEventListener('mousedown', close)
  }, [open])

  return (
    <div ref={root} className={`relative ${className}`}>
      <button
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label="Send request to another tool"
        title="Send this request to another tool"
        onClick={(event) => { event.stopPropagation(); setOpen((value) => !value) }}
        className={compact
          ? 'flex items-center gap-1 p-1.5 rounded text-purple-400 hover:text-purple-300 hover:bg-purple-900/30 transition-colors'
          : 'flex items-center gap-1 px-1.5 py-0.5 rounded border border-gray-700 text-gray-300 hover:bg-gray-700 transition-colors'}
      >
        <Send className="w-3 h-3" />
        {!compact && <>Send to <ChevronDown className="w-3 h-3" /></>}
      </button>
      {open && (
        <div
          role="menu"
          tabIndex={-1}
          className={`absolute z-50 mt-1 w-44 rounded border border-gray-700 bg-gray-800 py-1 shadow-xl ${align === 'right' ? 'right-0' : 'left-0'}`}
          onClick={(event) => event.stopPropagation()}
        >
          {HANDOFF_TOOLS.map((tool) => (
            <button
              key={tool.id}
              role="menuitem"
              type="button"
              className="block w-full px-3 py-1.5 text-left text-xs text-gray-200 hover:bg-gray-700"
              onClick={() => {
                setOpen(false)
                navigate(tool.path, { state: tool.state(seed) })
              }}
            >
              {tool.label}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
