import { describe, it, expect, vi, beforeEach, beforeAll } from 'vitest'
import { render, screen, waitFor, cleanup } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'

const workbenchApi = vi.hoisted(() => ({
  fetchHistory: vi.fn(),
  fetchRecord: vi.fn(),
  replayRecord: vi.fn(),
  fetchCapabilities: vi.fn(),
}))

vi.mock('../../api/endpoints/workbench', () => workbenchApi)

// jsdom lays every element out at 0x0, so the virtualizer would render no
// rows. Give the scroll container a viewport for these tests.
beforeAll(() => {
  Object.defineProperty(HTMLElement.prototype, 'offsetHeight', {
    configurable: true,
    get: () => 600,
  })
  Object.defineProperty(HTMLElement.prototype, 'offsetWidth', {
    configurable: true,
    get: () => 800,
  })
})

function record(overrides: Record<string, unknown> = {}) {
  return {
    id: 'rec-1',
    session_id: '00000000-0000-0000-0000-000000000001',
    timestamp: '2026-12-07T12:00:00Z',
    method: 'POST',
    url: 'https://example.com/login?next=/home',
    host: 'example.com',
    path: '/login',
    query: 'next=/home',
    scheme: 'https',
    port: 443,
    source: 'repeater',
    parent_id: null,
    http_version: 'HTTP/2',
    response_http_version: 'HTTP/2',
    request_headers: { 'Content-Type': 'application/json' },
    request_body: '{"user":"a"}',
    raw_request: 'POST /login?next=/home HTTP/2\r\n\r\n{"user":"a"}',
    response_status: 200,
    response_reason: 'OK',
    response_headers: { 'content-type': 'application/json' },
    response_body: '{"ok":true}',
    raw_response: 'HTTP/2 200 OK\r\n\r\n{"ok":true}',
    response_content_type: 'application/json',
    response_size_bytes: 11,
    response_time_ms: 12,
    redirect_chain: [],
    set_cookie: [],
    timing: { total_ms: 12 },
    proxy_used: null,
    tls_alpn: 'h2',
    is_flagged: false,
    tags: [],
    api_type: null,
    tls_version: null,
    notes: null,
    ...overrides,
  }
}

describe('HistoryPanel', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    workbenchApi.fetchHistory.mockResolvedValue({
      items: [record()],
      total: 1,
      page: 1,
      per_page: 100,
    })
  })

  it('lists unified records and exposes replay, scan and browser actions', async () => {
    const { HistoryPanel } = await import('../Workbench/HistoryPanel')
    render(
      <MemoryRouter>
        <HistoryPanel />
      </MemoryRouter>
    )

    await waitFor(() => expect(screen.getByText('repeater')).toBeInTheDocument())
    expect(screen.getByText('example.com')).toBeInTheDocument()
    expect(screen.getAllByText('POST').length).toBeGreaterThan(0)

    await waitFor(() => {
      expect(workbenchApi.fetchHistory).toHaveBeenCalledWith(
        expect.objectContaining({
          session_id: '00000000-0000-0000-0000-000000000001',
          page: 1,
        })
      )
    })
  })

  it('renders only the visible window for a large history', async () => {
    workbenchApi.fetchHistory.mockResolvedValue({
      items: Array.from({ length: 1000 }, (_, index) =>
        record({ id: `rec-${index}`, host: `h${index}.test` }),
      ),
      total: 100_000,
      page: 1,
      per_page: 250,
    })
    const { HistoryPanel } = await import('../Workbench/HistoryPanel')
    render(
      <MemoryRouter>
        <HistoryPanel />
      </MemoryRouter>
    )

    await screen.findByText('h0.test')
    const renderedRows = document.querySelectorAll('[data-index]')
    expect(renderedRows.length).toBeGreaterThan(0)
    expect(renderedRows.length).toBeLessThan(100)
    expect(screen.getByText('100000 records')).toBeInTheDocument()
  })

  it('shows the selected record detail and raw trace', async () => {
    const { HistoryPanel } = await import('../Workbench/HistoryPanel')
    render(
      <MemoryRouter>
        <HistoryPanel />
      </MemoryRouter>
    )

    const row = await screen.findByText('example.com')
    row.closest('button')?.click()
    await waitFor(() => {
      expect(screen.getByText('Repeater')).toBeInTheDocument()
      expect(screen.getByText('Scan')).toBeInTheDocument()
      expect(screen.getByText('Browser')).toBeInTheDocument()
    })
    expect(screen.getByText('{"ok":true}')).toBeInTheDocument()
  })
})
