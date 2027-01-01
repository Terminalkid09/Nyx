import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import {
  createSensorEnrollment,
  fetchSensorFrames,
  fetchSensorPackets,
  fetchSensorQuic,
  fetchSensorSmb,
  listSensors,
  revokeSensor,
} from '../../api/endpoints/sensors'
import { Sensors } from '../Sensors/Sensors'

vi.mock('../../api/endpoints/sensors', () => ({
  listSensors: vi.fn(),
  createSensorEnrollment: vi.fn(),
  revokeSensor: vi.fn(),
  fetchSensorPackets: vi.fn(),
  fetchSensorFrames: vi.fn(),
  fetchSensorQuic: vi.fn(),
  fetchSensorSmb: vi.fn(),
}))

const SENSOR = {
  sensor_id: 'sensor-1',
  name: 'edge-pi',
  scope_cidrs: ['10.0.0.0/24'],
  ports: [53, 443],
  created_at: '2027-01-01T10:00:00',
  agent_version: '1.0.0',
  online: true,
  last_seen: '2027-01-01T12:00:00',
  packets_received: 12,
  packets_accepted: 10,
  packets_dropped_out_of_scope: 1,
  packets_dropped_invalid: 1,
  bytes_received: 4096,
  batches: 3,
  packets_buffered: 10,
  frames_buffered: 4,
  quic_connections: 1,
}

const PACKET = {
  timestamp: '2027-01-01T12:00:00',
  proto: 'udp',
  service: 'dns',
  src: '10.0.0.5',
  dst: '10.0.0.53',
  sport: 53000,
  dport: 53,
  length: 74,
}

const FRAME = {
  frame_type: 'dns',
  timestamp: '2027-01-01T12:00:00',
  data: { query: 'example.com' },
  five_tuple: null,
}

const QUIC = {
  conn_id: 'quic-1',
  version_name: 'v1',
  sni: 'h3.example.com',
  alpn: ['h3'],
  http3: true,
  packet_count: 5,
  initial_decrypted: true,
  last_seen: '2027-01-01T12:00:00',
}

const SMB = {
  conn_id: 'smb-1',
  version: '3.1.1',
  dialect: '3.1.1',
  username: 'alice',
  domain: 'LAB',
  shares: ['data'],
  message_count: 7,
  last_seen: '2027-01-01T12:00:00',
}

function seedMocks() {
  vi.mocked(listSensors).mockResolvedValue([SENSOR])
  vi.mocked(createSensorEnrollment).mockResolvedValue({
    code: 'PAIR-123',
    name: 'rpi-lab',
    scope_cidrs: ['10.0.0.0/24', '2001:db8::/32'],
    ports: [53, 443],
    expires_at: '2027-01-01T12:10:00',
  })
  vi.mocked(revokeSensor).mockResolvedValue({ status: 'revoked', sensor_id: 'sensor-1' })
  vi.mocked(fetchSensorPackets).mockResolvedValue([PACKET])
  vi.mocked(fetchSensorFrames).mockResolvedValue([FRAME])
  vi.mocked(fetchSensorQuic).mockResolvedValue([QUIC])
  vi.mocked(fetchSensorSmb).mockResolvedValue([SMB])
}

describe('Sensors — Nyx Sensor UI', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    seedMocks()
  })

  afterEach(() => {
    cleanup()
  })

  it('shows paired sensors, passive-only notice and packet detail', async () => {
    render(<Sensors />)

    expect(await screen.findByText('edge-pi')).toBeTruthy()
    expect(screen.getByText('Online')).toBeTruthy()
    expect(screen.getByText('10.0.0.0/24')).toBeTruthy()
    expect(screen.getByText(/Passive capture only/)).toBeTruthy()
    expect(screen.getByText('10 accepted')).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: 'Inspect edge-pi' }))

    expect(await screen.findByText('10.0.0.5:53000')).toBeTruthy()
    expect(screen.getByText('10.0.0.53:53')).toBeTruthy()
    expect(screen.getByText('udp · dns')).toBeTruthy()
    expect(fetchSensorPackets).toHaveBeenCalledWith('sensor-1', 200)
  })

  it('creates a pairing code with parsed scope CIDRs and ports', async () => {
    render(<Sensors />)
    await screen.findByText('edge-pi')

    fireEvent.change(screen.getByLabelText('Sensor name'), { target: { value: 'rpi-lab' } })
    fireEvent.change(screen.getByLabelText('Scope CIDRs'), {
      target: { value: '10.0.0.0/24\n2001:db8::/32' },
    })
    fireEvent.change(screen.getByLabelText('Ports (optional)'), {
      target: { value: '53, 443' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Create pairing code' }))

    expect(await screen.findByTestId('sensor-pairing-code')).toHaveProperty('textContent', 'PAIR-123')
    expect(createSensorEnrollment).toHaveBeenCalledWith({
      name: 'rpi-lab',
      scope_cidrs: ['10.0.0.0/24', '2001:db8::/32'],
      ports: [53, 443],
    })
    expect(screen.getByTestId('sensor-enrollment').textContent).toContain('nyx-sensor -controller')
  })

  it('rejects an out-of-range port without calling the API', async () => {
    render(<Sensors />)
    await screen.findByText('edge-pi')

    fireEvent.change(screen.getByLabelText('Sensor name'), { target: { value: 'rpi-lab' } })
    fireEvent.change(screen.getByLabelText('Scope CIDRs'), { target: { value: '10.0.0.0/24' } })
    fireEvent.change(screen.getByLabelText('Ports (optional)'), { target: { value: '70000' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create pairing code' }))

    expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Port out of range: 70000')
    expect(createSensorEnrollment).not.toHaveBeenCalled()
  })

  it('loads decoded frames, QUIC and SMB tabs for the selected sensor', async () => {
    render(<Sensors />)
    await screen.findByText('edge-pi')
    fireEvent.click(screen.getByRole('button', { name: 'Inspect edge-pi' }))
    await screen.findByText('10.0.0.5:53000')

    fireEvent.click(screen.getByRole('tab', { name: 'Frames' }))
    expect(await screen.findByText(/example\.com/)).toBeTruthy()
    expect(fetchSensorFrames).toHaveBeenCalledWith('sensor-1', 200)

    fireEvent.click(screen.getByRole('tab', { name: 'QUIC' }))
    expect(await screen.findByText('h3.example.com')).toBeTruthy()
    expect(screen.getAllByText('HTTP/3').length).toBeGreaterThan(1)
    expect(fetchSensorQuic).toHaveBeenCalledWith('sensor-1')

    fireEvent.click(screen.getByRole('tab', { name: 'SMB' }))
    expect(await screen.findByText('alice')).toBeTruthy()
    expect(screen.getByText('LAB')).toBeTruthy()
    expect(screen.getByText('data')).toBeTruthy()
    expect(fetchSensorSmb).toHaveBeenCalledWith('sensor-1')
  })

  it('requires confirmation before revoking a sensor', async () => {
    vi.mocked(listSensors).mockResolvedValueOnce([SENSOR]).mockResolvedValueOnce([])
    render(<Sensors />)
    await screen.findByText('edge-pi')

    fireEvent.click(screen.getByRole('button', { name: 'Revoke edge-pi' }))
    expect(revokeSensor).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'Confirm revoke' }))
    await waitFor(() => expect(revokeSensor).toHaveBeenCalledWith('sensor-1'))
    expect(await screen.findByText(/No sensors paired yet/)).toBeTruthy()
  })
})
