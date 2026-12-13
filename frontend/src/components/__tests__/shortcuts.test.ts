import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  SHORTCUTS_STORAGE_KEY,
  chordFromEvent,
  defaultShortcuts,
  findConflict,
  loadShortcuts,
  saveShortcuts,
} from '../Layout/shortcuts'

function keyEvent(overrides: Partial<KeyboardEvent>): KeyboardEvent {
  return {
    key: 'k',
    ctrlKey: false,
    altKey: false,
    shiftKey: false,
    metaKey: false,
    ...overrides,
  } as KeyboardEvent
}

describe('keyboard shortcuts', () => {
  beforeEach(() => {
    window.localStorage.clear()
  })

  it('normalizes a chord in a stable order', () => {
    expect(chordFromEvent(keyEvent({ ctrlKey: true, altKey: true, key: 'ArrowRight' })))
      .toBe('Ctrl+Alt+ArrowRight')
    expect(chordFromEvent(keyEvent({ ctrlKey: true, shiftKey: true, key: 'n' })))
      .toBe('Ctrl+Shift+N')
  })

  it('ignores a modifier-only press', () => {
    expect(chordFromEvent(keyEvent({ key: 'Control', ctrlKey: true }))).toBeNull()
  })

  it('rejects a duplicate assignment', () => {
    const defaults = defaultShortcuts()
    expect(findConflict(defaults, 'nextTab', defaults.palette)).toBe('palette')
    expect(findConflict(defaults, 'nextTab', 'Ctrl+Alt+ArrowRight')).toBeNull()
  })

  it('persists a valid map and ignores malformed storage', () => {
    const next = { ...defaultShortcuts(), palette: 'Alt+K' }
    saveShortcuts(next)
    expect(loadShortcuts().palette).toBe('Alt+K')

    window.localStorage.setItem(SHORTCUTS_STORAGE_KEY, '{not json')
    expect(loadShortcuts().palette).toBe('Ctrl+K')
  })

  it('notifies listeners when saved', () => {
    const listener = vi.fn()
    window.addEventListener('nyx:shortcuts-changed', listener)
    saveShortcuts(defaultShortcuts())
    window.removeEventListener('nyx:shortcuts-changed', listener)
    expect(listener).toHaveBeenCalledTimes(1)
  })
})
