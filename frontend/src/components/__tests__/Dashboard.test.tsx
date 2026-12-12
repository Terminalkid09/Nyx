import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { apiClient } from '../../api/client'

vi.mock('../../api/client', () => ({
  apiClient: {
    get: vi.fn().mockRejectedValue(new Error('no backend')),
  },
}))

vi.mock('recharts', () => ({
  ResponsiveContainer: ({ children }: any) => <div>{children}</div>,
  PieChart: ({ children }: any) => <div>{children}</div>,
  Pie: () => null,
  Cell: () => null,
  Tooltip: () => null,
  LineChart: ({ children }: any) => <div>{children}</div>,
  Line: () => null,
  XAxis: () => null,
  YAxis: () => null,
  CartesianGrid: () => null,
  BarChart: ({ children }: any) => <div>{children}</div>,
  Bar: () => null,
  Legend: () => null,
}))

describe('Dashboard', () => {
  it('renders the dashboard header in loading state', async () => {
    const { Dashboard } = await import('../Dashboard')
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    )
    expect(screen.getByText('Dashboard')).toBeInTheDocument()
  })

  it('left the onboarding to the docs and keeps the actions visible', async () => {
    vi.mocked(apiClient.get).mockImplementation((url: string) => {
      if (url === '/api/dashboard/stats') {
        return Promise.resolve({
          data: {
            total_findings: 0,
            findings_by_severity: {},
            trends: [],
            top_endpoints: [],
            vuln_breakdown: [],
            scan_history: [],
            active_scans: 0,
            active_fuzz_jobs: 0,
            active_pipelines: 0,
            recommendations: 0,
            proxy_requests_today: 0,
            total_endpoints: 0,
            recent_findings: [],
          },
        } as any)
      }
      return Promise.resolve({ data: [] } as any)
    })

    const { Dashboard } = await import('../Dashboard')
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    )

    expect(await screen.findByText('New Scan')).toBeInTheDocument()
    expect(screen.queryByTestId('start-here')).not.toBeInTheDocument()
  })
})
