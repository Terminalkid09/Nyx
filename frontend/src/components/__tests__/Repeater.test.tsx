import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, cleanup, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'

const repeaterApi = vi.hoisted(() => ({
  sendRequest: vi.fn(),
  fetchTabs: vi.fn(),
  createTab: vi.fn(),
  closeTab: vi.fn(),
  fetchTabHistory: vi.fn(),
}))

vi.mock('../../api/endpoints/repeater', () => repeaterApi)

describe('Repeater', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    repeaterApi.sendRequest.mockResolvedValue({
      status: 200,
      headers: {},
      body: 'ok',
      time_ms: 10,
    })
  })

  it('keeps the prefill tab when backend tabs load (regression)', async () => {
    repeaterApi.fetchTabs.mockResolvedValue([
      { id: 'backend-1', name: 'Saved', created_at: '', history_count: 2 },
    ])
    repeaterApi.fetchTabHistory.mockResolvedValue([
      {
        method: 'GET',
        url: 'https://bank.example.com/transfer',
        headers: { Host: 'bank.example.com' },
        body: null,
        response_status: 200,
        response_headers: {},
        response_body: '',
        time_ms: 10,
        timestamp: '2026-01-01T00:00:00Z',
      },
    ])

    const { Repeater } = await import('../Repeater/Repeater')
    render(
      <MemoryRouter
        initialEntries={[
          {
            pathname: '/repeater',
            search: '',
            state: {
              url: 'target.example.com/api/login',
              method: 'POST',
              headers: 'Content-Type: application/json',
              body: '{"user":"a"}',
            },
          },
        ]}
      >
        <Repeater />
      </MemoryRouter>
    )

    // The prefilled URL must survive the backend tab merge.
    await waitFor(() => {
      expect(
        screen.getByPlaceholderText('target.com/api/endpoint')
      ).toHaveValue('target.example.com/api/login')
    })

    // Saved backend tab is appended, not replacing the prefill tab.
    await waitFor(() => {
      expect(repeaterApi.fetchTabs).toHaveBeenCalledTimes(1)
    })
    await waitFor(() => {
      expect(screen.getByText('Saved')).toBeInTheDocument()
    })
    expect(
      screen.getByPlaceholderText('target.com/api/endpoint')
    ).toHaveValue('target.example.com/api/login')
  })

  it('recomputes Content-Length from the edited body', async () => {
    repeaterApi.fetchTabs.mockResolvedValue([])

    const { Repeater } = await import('../Repeater/Repeater')
    render(
      <MemoryRouter
        initialEntries={[
          {
            pathname: '/repeater',
            state: {
              url: 'example.com/api',
              method: 'POST',
              headers: 'Content-Type: application/json',
              body: '{"a":1}',
            },
          },
        ]}
      >
        <Repeater />
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(screen.getByPlaceholderText('target.com/api/endpoint')).toHaveValue('example.com/api')
    })
    fireEvent.click(screen.getByTitle('Update Content-Length from the body'))
    expect(screen.getByPlaceholderText('Content-Type: application/json')).toHaveValue(
      'Content-Type: application/json\nContent-Length: 7',
    )
  })

  it('sends the selected HTTP version, redirect policy and options', async () => {
    repeaterApi.fetchTabs.mockResolvedValue([])

    const { Repeater } = await import('../Repeater/Repeater')
    render(
      <MemoryRouter
        initialEntries={[
          {
            pathname: '/repeater',
            state: { url: 'example.com/api', method: 'GET', headers: '', body: '' },
          },
        ]}
      >
        <Repeater />
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(screen.getByPlaceholderText('target.com/api/endpoint')).toHaveValue('example.com/api')
    })
    fireEvent.click(screen.getByTitle('Request options'))
    fireEvent.change(screen.getByLabelText('HTTP version'), { target: { value: '2' } })
    fireEvent.click(screen.getByLabelText('Follow redirects'))
    fireEvent.click(screen.getByLabelText('Stealth headers'))
    fireEvent.click(screen.getByRole('button', { name: 'Send' }))

    await waitFor(() => expect(repeaterApi.sendRequest).toHaveBeenCalledTimes(1))
    const options = repeaterApi.sendRequest.mock.calls[0][5]
    expect(options.http_version).toBe('2')
    expect(options.follow_redirects).toBe(true)
    expect(options.stealth).toBe(true)
  })

  it('replaces the empty initial tab with backend tabs when no prefill', async () => {
    repeaterApi.fetchTabs.mockResolvedValue([
      { id: 'backend-1', name: 'Saved', history_count: 1 },
    ])
    repeaterApi.fetchTabHistory.mockResolvedValue([
      {
        method: 'GET',
        url: 'https://bank.example.com/transfer',
        headers: {},
        body: null,
        response_status: 200,
        response_headers: {},
        response_body: '',
        time_ms: 10,
        timestamp: '2026-01-01T00:00:00Z',
      },
    ])

    const { Repeater } = await import('../Repeater/Repeater')
    render(
      <MemoryRouter initialEntries={[{ pathname: '/repeater' }]}>
        <Repeater />
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(repeaterApi.fetchTabs).toHaveBeenCalledTimes(1)
    })
    await waitFor(() => {
      expect(screen.getByText('Saved')).toBeInTheDocument()
    })
    // No prefill -> the loaded backend data fills the editor.
    await waitFor(() => {
      expect(
        screen.getByPlaceholderText('target.com/api/endpoint')
      ).toHaveValue('bank.example.com/transfer')
    })
  })
})