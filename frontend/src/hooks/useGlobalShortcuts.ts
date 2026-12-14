import { useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { chordFromEvent, SHORTCUTS, useShortcuts, type ShortcutId } from '../components/Layout/shortcuts'

const TYPING_TAGS = new Set(['INPUT', 'TEXTAREA', 'SELECT'])

function isTyping(): boolean {
  const element = document.activeElement as HTMLElement | null
  if (!element) return false
  return TYPING_TAGS.has(element.tagName) || element.isContentEditable
}

/**
 * Global, user-configurable shortcuts. Text fields keep their normal keys;
 * only the palette and Settings are allowed to steal a chord while typing.
 */
export function useGlobalShortcuts(): void {
  const navigate = useNavigate()
  const shortcuts = useShortcuts()

  useEffect(() => {
    const byChord = new Map<string, ShortcutId>()
    for (const item of SHORTCUTS) byChord.set(shortcuts[item.id], item.id)

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented) return
      const chord = chordFromEvent(event)
      if (!chord) return
      const action = byChord.get(chord)
      if (!action) return
      if (isTyping() && action !== 'palette' && action !== 'settings') return

      event.preventDefault()
      switch (action) {
        case 'palette':
          window.dispatchEvent(new CustomEvent('nyx:toggle-palette'))
          break
        case 'focusNav':
          window.dispatchEvent(new CustomEvent('nyx:focus-nav'))
          break
        case 'nextTab':
          window.dispatchEvent(new CustomEvent('nyx:cycle-tab', { detail: { direction: 1 } }))
          break
        case 'prevTab':
          window.dispatchEvent(new CustomEvent('nyx:cycle-tab', { detail: { direction: -1 } }))
          break
        case 'closeTab':
          window.dispatchEvent(new CustomEvent('nyx:close-tab'))
          break
        case 'newScan':
          navigate('/scan/new')
          break
        case 'globalSearch':
          navigate('/search')
          break
        case 'settings':
          navigate('/settings')
          break
      }
    }

    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [navigate, shortcuts])
}
