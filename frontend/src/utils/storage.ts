/**
 * localStorage can be unavailable (sandboxed renderer, storage disabled,
 * jsdom/Node test runners). A tutorial flag is not worth crashing a page over,
 * so every access goes through these helpers instead of throwing.
 */
export function readLocal(key: string): string | null {
  try {
    return window.localStorage.getItem(key)
  } catch {
    return null
  }
}

export function writeLocal(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value)
  } catch {
    // Storage unavailable: the setting simply does not persist.
  }
}
