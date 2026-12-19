import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, cleanup, waitFor, fireEvent } from '@testing-library/react'

const MESSAGES = [
  {
    id: 'msg-1',
    session_id: 'sess-1',
    request_id: 'req-1',
    direction: 'sent',
    timestamp: '2026-08-30T12:00:00Z',
    payload: '{"hello":1}',
    is_binary: false,
    payload_size: 11,
  },
]

vi.mock('../../api/endpoints/websocketMessages', () => ({
  fetchWebSocketMessages: vi.fn(async () => MESSAGES),
  deleteWebSocketMessage: vi.fn(async () => undefined),
}))

vi.mock('../../api/client', () => ({
  apiClient: {
    post: vi.fn(async () => ({
      data: {
        url: 'ws://127.0.0.1:8765/socket',
        sent: 1,
        received: ['echo:{"hello":1}'],
        errors: [],
        elapsed_seconds: 0.01,
      },
    })),
  },
}))

import { apiClient } from '../../api/client'
import { useProxyStore } from '../../store/useProxyStore'
import { WebSocketViewer } from '../WebSocketViewer/WebSocketViewer'

describe('WebSocketViewer — replay panel (#12)', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    useProxyStore.setState({
      requests: [
        {
          id: 'req-1',
          session_id: 'sess-1',
          timestamp: '2026-08-30T12:00:00Z',
          method: 'GET',
          url: 'http://127.0.0.1:8765/socket',
          host: '127.0.0.1',
          path: '/socket',
          http_version: 'HTTP/1.1',
          request_headers: {},
          request_body: null,
          response_status: 101,
          response_reason: 'Switching Protocols',
          response_headers: {},
          response_body: null,
          response_content_type: null,
          response_size_bytes: null,
          response_time_ms: null,
          is_flagged: false,
          tags: [],
          api_type: null,
          tls_version: null,
          notes: null,
        },
      ],
      selectedId: null,
      filter: {},
    })
  })

  it('seeds the replay URL from the selected frame request and posts frames', async () => {
    render(<WebSocketViewer />)

    await waitFor(() => expect(screen.getByText('Sent')).not.toBeNull())
    fireEvent.click(screen.getByText('Sent').closest('tr') as HTMLElement)

    const urlInput = screen.getByLabelText('Replay WebSocket URL') as HTMLInputElement
    expect(urlInput.value).toBe('ws://127.0.0.1:8765/socket')

    fireEvent.click(screen.getByText('Use selected frame'))
    const frames = screen.getByLabelText('Replay frames') as HTMLTextAreaElement
    expect(frames.value).toBe('{"hello":1}')
    fireEvent.click(screen.getByText('Replay'))

    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith('/api/ws/replay', {
        url: 'ws://127.0.0.1:8765/socket',
        headers: {},
        frames: ['{"hello":1}'],
        session_id: 'sess-1',
        delay_ms: 50,
        read_timeout: 1,
      }),
    )
    await waitFor(() => expect(screen.getByText(/received 1/)).not.toBeNull())
    expect(screen.getByText(/echo:/)).not.toBeNull()
  })
})
