/**
 * Canonical request handoff between Nyx surfaces.
 *
 * Proxy history, findings and Intruder results all describe the same HTTP
 * request in slightly different shapes. Tools used to rebuild router state by
 * hand, which made every new "send to ..." button a place to forget a field.
 * Build a RequestSeed once and let this module produce the state each tool
 * already knows how to consume.
 */
export type HeaderSource = Record<string, string> | string | null | undefined

export interface RequestSeed {
  method?: string | null
  url: string
  headers?: HeaderSource
  body?: string | null
  host?: string | null
  path?: string | null
  requestId?: string | null
  requestSessionId?: string | null
  parentId?: string | null
  findingId?: string | null
  cwe?: string | null
}

export function headerLines(headers: HeaderSource): string {
  if (!headers) return ''
  if (typeof headers === 'string') return headers.replace(/\r\n/g, '\n')
  return Object.entries(headers)
    .map(([name, value]) => `${name}: ${value}`)
    .join('\n')
}

function splitUrl(url: string): { host: string; path: string } {
  try {
    const parsed = new URL(url)
    return { host: parsed.host, path: `${parsed.pathname}${parsed.search}` }
  } catch {
    return { host: '', path: url }
  }
}

function base(seed: RequestSeed) {
  const method = (seed.method || 'GET').toUpperCase()
  const headers = headerLines(seed.headers)
  const body = seed.body || ''
  const parts = splitUrl(seed.url)
  return {
    method,
    url: seed.url,
    headers,
    body,
    host: seed.host || parts.host,
    path: seed.path || parts.path,
    request_id: seed.requestId || '',
    request_session_id: seed.requestSessionId || '',
    finding_id: seed.findingId || '',
    cwe: seed.cwe || '',
  }
}

export function repeaterState(seed: RequestSeed) {
  const b = base(seed)
  return {
    url: b.url,
    method: b.method,
    headers: b.headers,
    body: b.body,
    // Repeater links a replayed request back to its original history record.
    parentId: seed.parentId || seed.requestId || undefined,
  }
}

export function scannerState(seed: RequestSeed) {
  const b = base(seed)
  return {
    request_id: b.request_id,
    request_session_id: b.request_session_id,
    url: b.url,
    method: b.method,
    headers: b.headers,
    body: b.body,
    cwe: b.cwe,
  }
}

export function intruderState(seed: RequestSeed) {
  const b = base(seed)
  return {
    request_id: b.request_id,
    url: b.url,
    method: b.method,
    headers: b.headers,
    body: b.body,
    host: b.host,
    path: b.path,
  }
}

export function verifierState(seed: RequestSeed) {
  const b = base(seed)
  return { url: b.url, method: b.method, headers: b.headers, body: b.body, finding_id: b.finding_id }
}

export function abTestState(seed: RequestSeed) {
  const b = base(seed)
  return { url: b.url, method: b.method, headers: b.headers, body: b.body }
}

export function sequencerState(seed: RequestSeed) {
  const b = base(seed)
  return {
    url: b.url,
    method: b.method,
    headers: b.headers,
    body: b.body,
    request_session_id: b.request_session_id,
  }
}

export const HANDOFF_TOOLS = [
  { id: 'repeater', label: 'Repeater', path: '/workbench?tool=repeater', state: repeaterState },
  { id: 'scanner', label: 'Active Scanner', path: '/workbench?tool=scanner', state: scannerState },
  { id: 'intruder', label: 'Intruder', path: '/workbench?tool=intruder', state: intruderState },
  { id: 'verifier', label: 'Exploit Verifier', path: '/verifier', state: verifierState },
  { id: 'ab-test', label: 'A/B Test', path: '/ab-test', state: abTestState },
  { id: 'sequencer', label: 'Sequencer', path: '/sequencer', state: sequencerState },
] as const

export type HandoffTool = (typeof HANDOFF_TOOLS)[number]
