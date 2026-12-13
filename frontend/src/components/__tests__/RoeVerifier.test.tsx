import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { RulesOfEngagement } from '../RoE/RulesOfEngagement'
import { Verifier } from '../Verifier/Verifier'

const { PROFILE } = vi.hoisted(() => ({
  PROFILE: {
    id: '11111111-1111-1111-1111-111111111111',
    name: 'ACME engagement',
    targets: ['*.acme.test'],
    exclusions: ['admin.acme.test'],
    window_start: null,
    window_end: null,
    max_rps: 2,
    signature: 'deadbeef',
    signature_valid: true,
    active: true,
    created_at: '2026-10-26T10:00:00+00:00',
  },
}))

vi.mock('../../api/endpoints/roe', () => ({
  listRoEProfiles: vi.fn().mockResolvedValue([PROFILE]),
  createRoEProfile: vi.fn(),
  updateRoEProfile: vi.fn(),
  deleteRoEProfile: vi.fn(),
  setRoEProfileActive: vi.fn().mockResolvedValue({ ...PROFILE, active: false }),
  verifyRoEProfile: vi.fn(),
}))

vi.mock('../../api/endpoints/verifier', () => ({
  verifyExploit: vi.fn().mockResolvedValue({
    verdict: 'confirmed',
    signals: ['status_changed'],
    status_delta: 500,
    length_delta: 128,
    time_delta_ms: 12,
    similarity: 0.12,
  }),
}))

import { createRoEProfile, setRoEProfileActive } from '../../api/endpoints/roe'
import { verifyExploit } from '../../api/endpoints/verifier'

beforeEach(() => {
  vi.clearAllMocks()
})

afterEach(() => {
  cleanup()
})

describe('RulesOfEngagement', () => {
  it('renders signed profiles and toggles activation', async () => {
    render(<RulesOfEngagement />)

    await screen.findByText('ACME engagement')
    expect(screen.getByText('SIGNATURE VALID')).toBeInTheDocument()
    expect(screen.getByText('*.acme.test')).toBeInTheDocument()
    expect(screen.getByText('admin.acme.test')).toBeInTheDocument()
    expect(screen.getByText('2 req/s')).toBeInTheDocument()

    fireEvent.click(screen.getByTitle('Deactivate'))
    await waitFor(() =>
      expect(setRoEProfileActive).toHaveBeenCalledWith(PROFILE.id, false),
    )
  })

  it('can sign a profile that accepts any target', async () => {
    render(<RulesOfEngagement />)

    await screen.findByText('ACME engagement')
    fireEvent.click(screen.getByRole('button', { name: /New Profile/i }))
    fireEvent.change(screen.getByPlaceholderText('ACME Q4 external engagement'), {
      target: { value: 'Disposable lab' },
    })
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(screen.getByRole('button', { name: /Create and sign/i }))

    await waitFor(() =>
      expect(createRoEProfile).toHaveBeenCalledWith(
        expect.objectContaining({ name: 'Disposable lab', targets: ['*'] }),
      ),
    )
  })
})

describe('Verifier', () => {
  it('prefills the request from a tool handoff', () => {
    render(
      <MemoryRouter initialEntries={[{ pathname: '/verifier', state: {
        url: 'http://127.0.0.1:8099/product?id=1',
        method: 'POST',
        headers: 'Cookie: sid=a',
        body: 'q=x',
      } }]}>
        <Verifier />
      </MemoryRouter>,
    )

    expect(screen.getByDisplayValue('http://127.0.0.1:8099/product?id=1')).toBeInTheDocument()
    expect(screen.getByDisplayValue('Cookie: sid=a')).toBeInTheDocument()
    expect(screen.getByDisplayValue('q=x')).toBeInTheDocument()
    expect(screen.getByRole('combobox')).toHaveValue('POST')
  })

  it('submits the hypothesis and shows the differential verdict', async () => {
    render(<MemoryRouter><Verifier /></MemoryRouter>)

    fireEvent.change(
      screen.getByPlaceholderText('https://target.test/api/items?id=1'),
      { target: { value: 'https://target.test/api/items?id=1' } },
    )
    fireEvent.change(screen.getByPlaceholderText('id'), { target: { value: 'id' } })
    fireEvent.change(screen.getByPlaceholderText("1' OR 1=1--"), {
      target: { value: "1' OR 1=1--" },
    })
    fireEvent.click(screen.getByRole('button', { name: /verify/i }))

    await screen.findByText('Confirmed')
    expect(verifyExploit).toHaveBeenCalledWith(
      expect.objectContaining({
        url: 'https://target.test/api/items?id=1',
        param: 'id',
        payload: "1' OR 1=1--",
      }),
    )
    expect(screen.getByText('HTTP status changed')).toBeInTheDocument()
    expect(screen.getByText('+500')).toBeInTheDocument()
    expect(screen.getByText('12.0%')).toBeInTheDocument()
  })
})
