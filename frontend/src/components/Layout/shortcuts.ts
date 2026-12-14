import { useEffect, useState } from 'react'

export type ShortcutId =
  | 'palette'
  | 'focusNav'
  | 'nextTab'
  | 'prevTab'
  | 'closeTab'
  | 'newScan'
  | 'globalSearch'
  | 'settings'

export interface ShortcutDefinition {
  id: ShortcutId
  label: string
  description: string
  defaultChord: string
}

export const SHORTCUTS: ShortcutDefinition[] = [
  { id: 'palette', label: 'Command palette', description: 'Search every route and action', defaultChord: 'Ctrl+K' },
  { id: 'focusNav', label: 'Focus navigation', description: 'Jump to the sidebar filter', defaultChord: 'Alt+N' },
  { id: 'nextTab', label: 'Next workspace', description: 'Move to the next open workspace tab', defaultChord: 'Ctrl+Alt+ArrowRight' },
  { id: 'prevTab', label: 'Previous workspace', description: 'Move to the previous open workspace tab', defaultChord: 'Ctrl+Alt+ArrowLeft' },
  { id: 'closeTab', label: 'Close workspace', description: 'Close the current workspace tab', defaultChord: 'Ctrl+Alt+W' },
  { id: 'newScan', label: 'New scan', description: 'Open the pipeline builder', defaultChord: 'Ctrl+Shift+N' },
  { id: 'globalSearch', label: 'Search evidence', description: 'Open global traffic and finding search', defaultChord: 'Ctrl+Shift+F' },
  { id: 'settings', label: 'Settings', description: 'Open proxy, stealth and shortcut settings', defaultChord: 'Ctrl+,' },
]

export const SHORTCUTS_STORAGE_KEY = 'nyx:keyboard-shortcuts'

export type ShortcutMap = Record<ShortcutId, string>

export function defaultShortcuts(): ShortcutMap {
  return Object.fromEntries(SHORTCUTS.map((item) => [item.id, item.defaultChord])) as ShortcutMap
}

function normalizeKey(key: string): string {
  if (key === ' ') return 'Space'
  if (key === 'Esc') return 'Escape'
  if (key === 'ArrowUp' || key === 'ArrowDown' || key === 'ArrowLeft' || key === 'ArrowRight') return key
  if (key === ',') return ','
  if (key.length === 1) return key.toUpperCase()
  return key
}

/** Canonical chord for persistence and comparison, e.g. Ctrl+Alt+ArrowRight. */
export function chordFromEvent(event: Pick<KeyboardEvent, 'key' | 'ctrlKey' | 'altKey' | 'shiftKey' | 'metaKey'>): string | null {
  if (['Control', 'Alt', 'Shift', 'Meta'].includes(event.key)) return null
  const parts: string[] = []
  if (event.ctrlKey) parts.push('Ctrl')
  if (event.altKey) parts.push('Alt')
  if (event.shiftKey) parts.push('Shift')
  if (event.metaKey) parts.push('Meta')
  if (parts.length === 0) return null
  parts.push(normalizeKey(event.key))
  return parts.join('+')
}

export function loadShortcuts(): ShortcutMap {
  const defaults = defaultShortcuts()
  try {
    const raw = window.localStorage.getItem(SHORTCUTS_STORAGE_KEY)
    if (!raw) return defaults
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object') return defaults
    for (const item of SHORTCUTS) {
      const value = parsed[item.id]
      if (typeof value === 'string' && value.includes('+')) defaults[item.id] = value
    }
  } catch {
    // A corrupt preference must not stop the app from opening.
  }
  return defaults
}

export function findConflict(shortcuts: ShortcutMap, id: ShortcutId, chord: string): ShortcutId | null {
  return SHORTCUTS.find((item) => item.id !== id && shortcuts[item.id] === chord)?.id ?? null
}

export function saveShortcuts(next: ShortcutMap): void {
  try {
    window.localStorage.setItem(SHORTCUTS_STORAGE_KEY, JSON.stringify(next))
  } catch {
    // Private mode: the in-memory state still applies for this session.
  }
  window.dispatchEvent(new CustomEvent('nyx:shortcuts-changed', { detail: next }))
}

export function useShortcuts(): ShortcutMap {
  const [shortcuts, setShortcuts] = useState<ShortcutMap>(() => loadShortcuts())
  useEffect(() => {
    const update = (event: Event) => {
      const detail = (event as CustomEvent<ShortcutMap>).detail
      setShortcuts(detail || loadShortcuts())
    }
    window.addEventListener('nyx:shortcuts-changed', update)
    return () => window.removeEventListener('nyx:shortcuts-changed', update)
  }, [])
  return shortcuts
}
