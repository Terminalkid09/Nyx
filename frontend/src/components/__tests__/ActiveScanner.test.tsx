import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { ActiveScanner } from '../Scanner/ActiveScanner'

const scannerApi = vi.hoisted(() => ({
  enqueueActiveScan: vi.fn(),
  fetchScanJob: vi.fn(),
  fetchActiveScanJob: vi.fn(),
  cancelScanJob: vi.fn(),
}))

vi.mock('../../api/endpoints/activeScanner', () => scannerApi)
vi.mock('../ProxyRequestPicker/ProxyRequestPicker', () => ({
  ProxyRequestPicker: () => <div data-testid="request-picker" />,
}))

const SESSION_ID = '00000000-0000-0000-0000-000000000001'

const queued = {
  id: 'job-1',
  session_id: SESSION_ID,
  scan_type: 'active',
  target_url: 'https://target.test/search?q=1',
  status: 'pending',
  progress: 0,
  total_tasks: 1,
  completed_tasks: 0,
  results: [],
  result_count: 0,
  error: null,
  created_at: '2026-12-07T12:00:00Z',
  started_at: null,
  completed_at: null,
}

const done = {
  ...queued,
  status: 'done',
  progress: 100,
  completed_tasks: 1,
  result_count: 1,
  results: [{
    check: 'sqli',
    severity: 'high',
    title: 'SQL Injection',
    description: 'q is injectable',
    cwe: 'CWE-89',
    param: 'q',
    cvss_score: 9.8,
  }],
}

describe('ActiveScanner queue', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    scannerApi.fetchActiveScanJob.mockResolvedValue(null)
    scannerApi.enqueueActiveScan.mockResolvedValue(queued)
    scannerApi.fetchScanJob.mockResolvedValue(done)
  })

  it('queues a scan, polls progress and renders findings', async () => {
    render(
      <MemoryRouter>
        <ActiveScanner />
      </MemoryRouter>,
    )

    fireEvent.click(screen.getByLabelText('Custom URL'))
    fireEvent.change(screen.getByPlaceholderText('https://example.com/page?param=value'), {
      target: { value: 'https://target.test/search?q=1' },
    })
    fireEvent.click(screen.getByLabelText('SQL Injection'))
    fireEvent.click(screen.getByText('Queue Active Scan'))

    await waitFor(() => {
      expect(scannerApi.enqueueActiveScan).toHaveBeenCalledWith(
        expect.objectContaining({
          session_id: SESSION_ID,
          target_params: ['q'],
          checks: ['sqli'],
        }),
      )
    })

    await waitFor(
      () => expect(screen.getByText('CWE-89')).toBeInTheDocument(),
      { timeout: 3000 },
    )
    expect(screen.getAllByText('SQL Injection').length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText('param: q')).toBeInTheDocument()
  })
})
