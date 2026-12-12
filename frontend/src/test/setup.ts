import '@testing-library/jest-dom'

// jsdom in this runner does not expose localStorage; the app already treats
// storage as optional, but tests need a real in-memory implementation.
if (typeof window !== 'undefined' && !window.localStorage) {
  const values = new Map<string, string>()
  Object.defineProperty(window, 'localStorage', {
    configurable: true,
    value: {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => { values.set(key, String(value)) },
      removeItem: (key: string) => { values.delete(key) },
      clear: () => { values.clear() },
      key: (index: number) => Array.from(values.keys())[index] ?? null,
      get length() { return values.size },
    },
  })
}
