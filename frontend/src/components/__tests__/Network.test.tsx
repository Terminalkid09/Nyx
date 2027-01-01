import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, cleanup, waitFor, fireEvent } from '@testing-library/react'

// ── Mock useNavigate — Network is rendered outside a Router in tests ─────────
const mockNavigate = vi.fn()
vi.mock('react-router-dom', () => ({
  useNavigate: () => mockNavigate,
}))

import { Network } from '../Network/Network'

// ── Mock the axios apiClient so no real backend is contacted ─────────────────

const STATUS_IDLE = {
  running: false,
  interface: '',
  bpf_filter: '',
  pcap_path: null,
  stats: {
    pps: 0, bps: 0, active_flows: 0, tcp_streams: 0, udp_flows: 0,
    bytes_total: 0, packets_total: 0, errors: 0,
    by_protocol: {}, by_port: {}, timestamp: '2026-08-30T12:00:00',
  },
  tcp_streams: 0,
  udp_flows: 0,
  packets_buffered: 0,
  frames_buffered: 0,
}

const INTERFACES = [
  { name: 'Wi-Fi', is_up: true, is_loopback: false, ipv4: ['192.168.1.59'], is_default: true },
  { name: 'McAfee_VPN', is_up: true, is_loopback: false, ipv4: ['10.0.7.232'], is_default: false },
  { name: 'Ethernet', is_up: false, is_loopback: false, ipv4: [], is_default: false },
  { name: 'Loopback Pseudo-Interface 1', is_up: true, is_loopback: true, ipv4: ['127.0.0.1'], is_default: false },
]

vi.mock('../../api/client', () => {
  return {
    apiClient: {
      get: vi.fn(async (url: string) => {
        if (url === '/api/network/status') {
          return { data: { ...STATUS_IDLE } }
        }
        if (url === '/api/network/interfaces') {
          return { data: INTERFACES }
        }
        return { data: [] }
      }),
      post: vi.fn(async () => ({ data: {} })),
      delete: vi.fn(async () => ({ data: {} })),
    },
  }
})

import { apiClient } from '../../api/client'

/** Restore the module-level default mock — mockImplementation set by one
 *  test persists into the next, so every beforeEach must re-seed it. */
function mockDefault() {
  vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
    if (url === '/api/network/status') return { data: { ...STATUS_IDLE } }
    if (url === '/api/network/interfaces') return { data: INTERFACES }
    return { data: [] }
  })
}

describe('Network — adaptive capture UI', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    mockDefault()
  })

  it('defaults the interface selector to "auto" and lists discovered interfaces', async () => {
    render(<Network />)
    // The dropdown eventually renders with the auto option preselected.
    const select = (await screen.findByRole('combobox')) as HTMLSelectElement
    expect(select.value).toBe('auto')
    await waitFor(() => expect(screen.getByText(/Auto — follow active interface/)).not.toBeNull())
    // Interfaces from /api/network/interfaces appear as options.
    await waitFor(() => expect((select.options.length) >= 5).toBe(true))
    expect(select.textContent).toContain('Wi-Fi — active')
    expect(select.textContent).toContain('McAfee_VPN')
    expect(select.textContent).toContain('Ethernet (down)')
    expect(select.textContent).toContain('Loopback Pseudo-Interface 1 (loopback)')
    expect(apiClient.get).toHaveBeenCalledWith('/api/network/interfaces')
  })

  it('shows the interface_changes badge when the watchdog rebound', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') {
        return {
          data: {
            ...STATUS_IDLE,
            running: true,
            interface: 'Ethernet',
            interface_changes: 2,
            stats: { ...STATUS_IDLE.stats, packets_total: 42 },
          },
        }
      }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      return { data: [] }
    })

    render(<Network />)
    await waitFor(() =>
      expect(screen.getByText(/2 interface changes/)).not.toBeNull(),
    )
    // No badge in singular wording path is fine; also confirm the rebound
    // interface is shown in the status line.
    await waitFor(() => expect(screen.getByText(/Capturing on Ethernet/)).not.toBeNull())
  })

  it('hides the badge when there were no interface changes', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE } }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      return { data: [] }
    })

    render(<Network />)
    await waitFor(() => expect(screen.getByText(/Capture stopped/)).not.toBeNull())
    expect(screen.queryByText(/interface change/)).toBeNull()
  })

  it('falls back to the free-text input when /interfaces is unavailable', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE } }
      if (url === '/api/network/interfaces') {
        throw new Error('404 — older backend')
      }
      return { data: [] }
    })

    render(<Network />)
    // The text fallback keeps capture usable on older backends.
    const input = await screen.findByPlaceholderText(/Interface \(e\.g\. Wi-Fi/)
    expect(input).not.toBeNull()
    expect(screen.queryByRole('combobox')).toBeNull()
  })
})

describe('Network — BPF protocol checkboxes + advanced mode', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    mockDefault()
  })

  it('composes the BPF from checked protocols and sends it on Start', async () => {
    render(<Network />)
    // Default: all four on → the backend's widened default expression.
    await waitFor(() =>
      expect(screen.getByText(/→ tcp or udp or icmp or arp/)).not.toBeNull(),
    )
    // Uncheck ICMP + ARP → only tcp or udp remains.
    fireEvent.click(screen.getByRole('checkbox', { name: 'ICMP' }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'ARP' }))
    await waitFor(() => expect(screen.getByText(/→ tcp or udp$/)).not.toBeNull())

    fireEvent.click(screen.getByText('Start Capture'))
    expect(apiClient.post).toHaveBeenCalledWith('/api/network/capture/start', {
      interface: 'auto',
      bpf_filter: 'tcp or udp',
      pcap_path: null,
    })
  })

  it('disables Start when no protocol is selected', async () => {
    render(<Network />)
    await waitFor(() => screen.getByRole('combobox'))
    for (const p of ['TCP', 'UDP', 'ICMP', 'ARP']) {
      fireEvent.click(screen.getByRole('checkbox', { name: p }))
    }
    await waitFor(() =>
      expect(screen.getByText(/no protocol selected/)).not.toBeNull(),
    )
    const btn = screen.getByText('Start Capture').closest('button') as HTMLButtonElement
    expect(btn.disabled).toBe(true)
  })

  it('advanced mode swaps checkboxes for a raw BPF input seeded with the composed expression', async () => {
    render(<Network />)
    await waitFor(() => screen.getByRole('combobox'))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Advanced BPF' }))
    const raw = await screen.findByPlaceholderText(/raw BPF/)
    expect((raw as HTMLInputElement).value).toBe('tcp or udp or icmp or arp')
    // Editing the raw expression is what gets sent on Start.
    fireEvent.change(raw, { target: { value: 'tcp port 443' } })
    fireEvent.click(screen.getByText('Start Capture'))
    expect(apiClient.post).toHaveBeenCalledWith('/api/network/capture/start', {
      interface: 'auto',
      bpf_filter: 'tcp port 443',
      pcap_path: null,
    })
  })

  it('blocks Start when Advanced BPF is cleared and never posts an empty filter', async () => {
    render(<Network />)
    await waitFor(() => screen.getByRole('combobox'))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Advanced BPF' }))
    const raw = (await screen.findByPlaceholderText(/raw BPF/)) as HTMLInputElement
    expect(raw.value).toBe('tcp or udp or icmp or arp')

    // Whitespace-only must be treated as empty, not sent as a capture-all filter.
    fireEvent.change(raw, { target: { value: '   ' } })
    await waitFor(() =>
      expect(screen.getByText(/Advanced BPF is empty — Start is disabled/)).not.toBeNull(),
    )
    const button = screen.getByText('Start Capture').closest('button') as HTMLButtonElement
    expect(button.disabled).toBe(true)
    expect(button.title).toContain('Advanced BPF cannot be empty')
    fireEvent.click(button)
    expect(apiClient.post).not.toHaveBeenCalled()

    // Typing a real expression re-enables Start and sends exactly that BPF.
    fireEvent.change(raw, { target: { value: 'udp port 5353' } })
    await waitFor(() => expect(button.disabled).toBe(false))
    fireEvent.click(button)
    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith('/api/network/capture/start', {
        interface: 'auto',
        bpf_filter: 'udp port 5353',
        pcap_path: null,
      }),
    )
  })
})

describe('Network — packet detail (double-click, Wireshark-style)', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    mockDefault()
  })

  const PACKETS = [
    {
      seq: 42,
      timestamp: '2026-08-30T12:00:00',
      length: 74,
      proto: 'tcp',
      src: '10.0.0.1',
      dst: '93.184.216.34',
      sport: 54321,
      dport: 80,
    },
  ]

  const DETAIL = {
    seq: 42,
    timestamp: '2026-08-30T12:00:00',
    length: 74,
    sniffed_on: 'Wi-Fi',
    proto: 'tcp',
    layers: [
      { name: 'Ethernet', fields: { dst: '11:22:33:44:55:66' } },
      { name: 'IP', fields: { src: '10.0.0.1', dst: '93.184.216.34' } },
      { name: 'TCP', fields: { dport: { repr: 'http', raw: 80 } } },
    ],
    hexdump: '0000  11 22 33 44 55 66  aa bb cc dd ee ff  08 00',
  }

  it('double-clicking a packet row fetches and renders the layer tree', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE } }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      if (url === '/api/network/packets') return { data: PACKETS }
      if (url === '/api/network/packets/42') return { data: DETAIL }
      return { data: [] }
    })

    render(<Network />)
    const srcCell = await screen.findByText('10.0.0.1')
    fireEvent.doubleClick(srcCell.closest('tr')!)

    await waitFor(() =>
      expect(screen.getByText(/Packet #42/)).not.toBeNull(),
    )
    // Layer tree renders Wireshark-style names, fields and the bytes pane.
    await waitFor(() => expect(screen.getByText('Ethernet')).not.toBeNull())
    expect(screen.getByText('IP')).not.toBeNull()
    // "TCP" also matches the BPF checkbox label behind the modal — the
    // layer row is the one inside a <button>.
    expect(screen.getAllByText('TCP').length).toBeGreaterThan(0)
    // dst IP appears in the table row AND the IP layer fields — both fine.
    expect(screen.getAllByText('93.184.216.34').length).toBeGreaterThan(0)
    // testing-library normalizes runs of whitespace — match the hexdump flexibly.
    expect(screen.getByText(/0000\s+11 22 33/)).not.toBeNull()
    expect(apiClient.get).toHaveBeenCalledWith('/api/network/packets/42')

    // Collapsing a layer hides its fields.
    const tcpLayer = screen.getAllByText('TCP').find((el) => el.closest('button'))!
    fireEvent.click(tcpLayer)
    await waitFor(() => expect(screen.queryByText('http')).toBeNull())

    // Close button dismisses the modal.
    fireEvent.click(screen.getByRole('button', { name: 'Close packet detail' }))
    expect(screen.queryByText(/Packet #42/)).toBeNull()
  })

  it('shows a friendly error when the packet left the buffer (404)', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE } }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      if (url === '/api/network/packets') return { data: PACKETS }
      if (url === '/api/network/packets/42') {
        throw Object.assign(new Error('Request failed'), {
          response: { data: { detail: 'Packet 42 not in buffer' } },
        })
      }
      return { data: [] }
    })

    render(<Network />)
    const srcCell = await screen.findByText('10.0.0.1')
    fireEvent.doubleClick(srcCell.closest('tr')!)

    await waitFor(() =>
      expect(screen.getByText(/Packet 42 not in buffer/)).not.toBeNull(),
    )
  })
})

describe('Network — MITM stream integration (Proxy link + stream detail)', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    mockDefault()
  })

  const STREAMS = [
    {
      stream_id: '192.168.1.59-93.184.216.34-54321-443-6',
      five_tuple: {
        src_ip: '192.168.1.59', dst_ip: '93.184.216.34',
        src_port: 54321, dst_port: 443, protocol: 6,
      },
      transport: 'tcp',
      frame_count: 12,
      start_time: '2026-08-30T12:00:00',
      last_seen: '2026-08-30T12:00:10',
      bytes_total: 4096,
      sni: 'example.com',
      link: { type: 'proxy', protocol: 'tls' },
    },
  ]

  const STREAM_FRAMES = [
    {
      frame_type: 'tls',
      timestamp: '2026-08-30T12:00:01',
      data: { sni: 'example.com', note: 'TLS handled by mitmproxy' },
    },
    {
      frame_type: 'tcp_frame',
      timestamp: '2026-08-30T12:00:02',
      data: { seq: 1, payload_length: 517, is_client: true },
    },
  ]

  it('renders the SNI label and a clickable Proxy chip that navigates', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE } }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      if (url === '/api/network/streams') return { data: STREAMS }
      return { data: [] }
    })

    render(<Network />)

    // SNI column shows the hostname extracted from the ClientHello.
    await waitFor(() => expect(screen.getByText('example.com')).not.toBeNull())

    // The Proxy chip is a real button — clicking it jumps to the Proxy tab.
    const chip = screen.getByRole('button', { name: /tls → Proxy tab/ })
    fireEvent.click(chip)
    expect(mockNavigate).toHaveBeenCalledWith('/workbench?tool=history')
  })

  it('double-clicking a stream row opens the frame-by-frame conversation', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE } }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      if (url === '/api/network/streams') return { data: STREAMS }
      if (url === '/api/network/streams/192.168.1.59-93.184.216.34-54321-443-6/frames') {
        return { data: STREAM_FRAMES }
      }
      return { data: [] }
    })

    render(<Network />)
    const sniCell = await screen.findByText('example.com')
    fireEvent.doubleClick(sniCell.closest('tr')!)

    // Modal header shows the five-tuple + SNI.
    await waitFor(() =>
      expect(screen.getByText(/192\.168\.1\.59:54321 → 93\.184\.216\.34:443 · example\.com/)).not.toBeNull(),
    )
    // Frames render with type coloring and the shared frameSummary text.
    await waitFor(() => expect(screen.getByText(/TLS → example\.com/)).not.toBeNull())
    expect(screen.getByText(/TCP seq=1 len=517 C→S/)).not.toBeNull()
    expect(apiClient.get).toHaveBeenCalledWith(
      '/api/network/streams/192.168.1.59-93.184.216.34-54321-443-6/frames',
    )

    // Close dismisses the modal (the five-tuple alone also exists in the
    // table row behind it — assert on the modal-only header + SNI combo).
    fireEvent.click(screen.getByRole('button', { name: 'Close stream detail' }))
    expect(screen.queryByText(/54321 → 93\.184\.216\.34:443 · example\.com/)).toBeNull()
  })

  it('shows an error in the stream modal when the frames request fails', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE } }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      if (url === '/api/network/streams') return { data: STREAMS }
      if (url.startsWith('/api/network/streams/')) {
        throw Object.assign(new Error('Request failed'), {
          response: { data: { detail: 'stream not found' } },
        })
      }
      return { data: [] }
    })

    render(<Network />)
    const sniCell = await screen.findByText('example.com')
    fireEvent.doubleClick(sniCell.closest('tr')!)

    await waitFor(() =>
      expect(screen.getByText(/stream not found/)).not.toBeNull(),
    )
  })
})

describe('Network — capture visibility warnings (virtual adapter + single-host filter)', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    mockDefault()
  })

  it('warns when capturing on a VPN/virtual adapter (running)', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') {
        return { data: { ...STATUS_IDLE, running: true, interface: 'McAfee_VPN' } }
      }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      return { data: [] }
    })

    render(<Network />)
    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('McAfee_VPN')
    expect(alert.textContent).toContain('VPN/virtual adapter')
  })

  it('warns pre-start when a virtual adapter is selected in the dropdown', async () => {
    render(<Network />)
    const select = (await screen.findByRole('combobox')) as HTMLSelectElement
    fireEvent.change(select, { target: { value: 'McAfee_VPN' } })
    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('McAfee_VPN')
  })

  it('does not warn on a physical adapter', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') {
        return { data: { ...STATUS_IDLE, running: true, interface: 'Wi-Fi' } }
      }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      return { data: [] }
    })

    render(<Network />)
    await waitFor(() => expect(screen.getByText(/Capturing on Wi-Fi/)).not.toBeNull())
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('warns when the active filter is a single host (running)', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') {
        return {
          data: {
            ...STATUS_IDLE,
            running: true,
            interface: 'Wi-Fi',
            bpf_filter: 'host 216.24.57.15',
          },
        }
      }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      return { data: [] }
    })

    render(<Network />)
    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('host 216.24.57.15')
    expect(alert.textContent).toContain('only')
  })

  it('warns live while typing a host filter in Advanced mode', async () => {
    render(<Network />)
    await screen.findByRole('combobox')
    fireEvent.click(screen.getByRole('checkbox', { name: 'Advanced BPF' }))
    const raw = (await screen.findByPlaceholderText(/raw BPF/)) as HTMLInputElement
    fireEvent.change(raw, { target: { value: 'host 93.184.216.34' } })
    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('host 93.184.216.34')
  })

  it('does not warn for wide filters', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') {
        return {
          data: { ...STATUS_IDLE, running: true, interface: 'Wi-Fi', bpf_filter: 'tcp or udp' },
        }
      }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      return { data: [] }
    })

    render(<Network />)
    await waitFor(() => expect(screen.getByText(/Capturing on Wi-Fi/)).not.toBeNull())
    expect(screen.queryByRole('alert')).toBeNull()
  })
})

describe('Network — QUIC connections table', () => {
  const QUIC_CONNS = [
    {
      conn_id: 'aabbccdd11223344',
      dcid: 'aabbccdd11223344',
      version: 1,
      packet_count: 42,
      packet_types: { initial: 1, handshake: 3, short: 38 },
      first_seen: '2026-09-03T08:41:30',
      last_seen: '2026-09-03T08:41:33',
      five_tuple: { src_ip: '192.168.1.59', dst_ip: '142.250.184.174', src_port: 55000, dst_port: 443 },
    },
    {
      conn_id: 'ffff000011112222',
      dcid: 'ffff000011112222',
      version: 2,
      packet_count: 7,
      packet_types: { initial: 1, short: 6 },
      first_seen: '2026-09-03T08:41:31',
      last_seen: '2026-09-03T08:41:34',
      five_tuple: { src_ip: '172.217.16.14', dst_ip: '192.168.1.59', src_port: 443, dst_port: 55001 },
    },
  ]

  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE, running: true, interface: 'Wi-Fi' } }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      if (url === '/api/network/quic') return { data: QUIC_CONNS }
      return { data: [] }
    })
  })

  it('hides the section entirely when there are no QUIC connections', async () => {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE, running: true, interface: 'Wi-Fi' } }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      return { data: [] }
    })

    render(<Network />)
    await waitFor(() => expect(screen.getByText(/Capturing on Wi-Fi/)).not.toBeNull())
    expect(screen.queryByText(/QUIC connections/)).toBeNull()
  })

  it('shows a collapsed table that expands to the per-connection rows', async () => {
    render(<Network />)

    // Section appears (collapsed by default) once connections exist.
    const toggle = await screen.findByRole('button', { name: /QUIC connections \(2\)/ })
    // Rows not rendered while collapsed.
    expect(screen.queryByText('142.250.184.174:443')).toBeNull()

    fireEvent.click(toggle)

    // Peer resolved to the 443-speaking side for both directions.
    expect(await screen.findByText('142.250.184.174:443')).not.toBeNull()
    expect(screen.getByText('aabbccdd1122…')).not.toBeNull()   // conn id truncated
    expect(screen.getByText('42')).not.toBeNull()                  // packet count
    expect(screen.getByText(/initial×1 \+ handshake×3 \+ short×38/)).not.toBeNull()
    // Second connection (server-initiated row): peer is the src side.
    expect(screen.getByText('172.217.16.14:443')).not.toBeNull()  // server-initiated row: peer = src side
    expect(screen.getByText(/v2/)).not.toBeNull()
    // Collapsing again hides the rows.
    fireEvent.click(screen.getByRole('button', { name: /QUIC connections \(2\)/ }))
    expect(screen.queryByText('142.250.184.174:443')).toBeNull()
  })

  it('shows SNI, ALPN and HTTP/3 metadata from decrypted Initial packets', async () => {
    const rich = [
      {
        ...QUIC_CONNS[0],
        version: 0x6b3343cf,
        version_name: 'v2',
        sni: 'h3.example.test',
        alpn: ['h3', 'h3-29'],
        tls_versions: ['0x0304'],
        http3: true,
        initial_decrypted: true,
      },
      QUIC_CONNS[1],
    ]
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE, running: true, interface: 'Wi-Fi' } }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      if (url === '/api/network/quic') return { data: rich }
      return { data: [] }
    })

    render(<Network />)
    fireEvent.click(await screen.findByRole('button', { name: /QUIC connections \(2\)/ }))
    expect(await screen.findByText('h3.example.test')).not.toBeNull()
    expect(screen.getByText('h3, h3-29')).not.toBeNull()
    expect(screen.getAllByText('HTTP/3').length).toBeGreaterThan(0)
  })

  it('opens the connection detail modal on double-click of a quic frames row', async () => {
    const QUIC_FRAME = {
      frame_type: 'quic',
      timestamp: '2026-09-03T08:41:33',
      data: {
        aggregated: true,
        conn_id: 'aabbccdd11223344',
        dcid: 'aabbccdd11223344',
        version: 1,
        sni: 'h3.example.test',
        alpn: ['h3'],
        tls_versions: ['0x0304'],
        http3: true,
        packet_count: 3,
        packet_types: { initial: 1, short: 2 },
      },
      five_tuple: { src_ip: '192.168.1.59', dst_ip: '142.250.184.174', src_port: 55000, dst_port: 443, protocol: 17 },
    }
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE, running: true, interface: 'Wi-Fi' } }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      if (url === '/api/network/quic') return { data: QUIC_CONNS }
      if (url === '/api/network/frames') return { data: [QUIC_FRAME] }
      return { data: [] }
    })

    render(<Network />)

    // The aggregated frame row appears in the frames list (CID truncated to 8).
    const row = await screen.findByText(/QUIC conn aabbccdd… · 3 packets/)
    // Enriched live from the registry: 42 packets there vs 3 in the frame.
    fireEvent.doubleClick(row)

    const dialog = await screen.findByLabelText('Close QUIC detail')
    expect(dialog).not.toBeNull()
    // Modal shows registry-live count (42), the full CID, five-tuple, types.
    expect(screen.getByText('42')).not.toBeNull()
    expect(screen.getByText('aabbccdd11223344')).not.toBeNull()
    expect(screen.getByText(/192.168.1.59:55000 → 142.250.184.174:443 · UDP/)).not.toBeNull()
    expect(screen.getByText('initial: 1')).not.toBeNull()
    expect(screen.getByText('short: 38')).not.toBeNull()
    // Initial metadata is visible in the modal (SNI/ALPN/TLS versions/HTTP/3).
    // The live registry row (QUIC_CONNS[0]) has no SNI, so this value comes
    // from the frame's Initial metadata.
    expect(screen.getByText('h3.example.test')).not.toBeNull()
    expect(screen.getByText('h3')).not.toBeNull()
    expect(screen.getByText('0x0304')).not.toBeNull()
    expect(screen.getAllByText('HTTP/3').length).toBeGreaterThan(0)

    // Close restores the base view.
    fireEvent.click(dialog)
    expect(screen.queryByLabelText('Close QUIC detail')).toBeNull()
  })
})

describe('Network — offline PCAP import (F-08)', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    mockDefault()
  })

  it('uploads the file as the raw body and shows the offline banner', async () => {
    let imported = false
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') {
        return {
          data: imported
            ? { ...STATUS_IDLE, mode: 'import', import_file: 'capture.pcap', import_packets: 2 }
            : { ...STATUS_IDLE },
        }
      }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      return { data: [] }
    })
    vi.mocked(apiClient.post).mockImplementation(async (url: string) => {
      if (url === '/api/network/import') {
        imported = true
        return { data: { status: 'imported', packets: 2 } }
      }
      return { data: {} }
    })

    render(<Network />)

    const input = (await screen.findByLabelText('PCAP file')) as HTMLInputElement
    const file = new File([new Uint8Array([1, 2, 3])], 'capture.pcap', {
      type: 'application/octet-stream',
    })
    fireEvent.change(input, { target: { files: [file] } })

    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith(
        '/api/network/import',
        file,
        expect.objectContaining({
          params: { filename: 'capture.pcap' },
          timeout: 120000,
        }),
      ),
    )
    await waitFor(() => expect(screen.getByText(/Offline import:/)).not.toBeNull())
    expect(screen.getAllByText(/capture\.pcap/).length).toBeGreaterThan(0)
    // Both the banner and the status line report the packet count.
    expect(screen.getAllByText(/2 packets/).length).toBeGreaterThan(0)
  })

  it('clears the import and returns to the stopped state', async () => {
    let cleared = false
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') {
        return {
          data: cleared
            ? { ...STATUS_IDLE }
            : { ...STATUS_IDLE, mode: 'import', import_file: 'capture.pcap', import_packets: 2 },
        }
      }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      return { data: [] }
    })
    vi.mocked(apiClient.delete).mockImplementation(async () => {
      cleared = true
      return { data: { status: 'cleared' } }
    })

    render(<Network />)

    await waitFor(() => expect(screen.getByText(/Offline import:/)).not.toBeNull())
    fireEvent.click(screen.getByText('Clear'))

    await waitFor(() => expect(apiClient.delete).toHaveBeenCalledWith('/api/network/import'))
    await waitFor(() => expect(screen.queryByText(/Offline import:/)).toBeNull())
    expect(screen.getByText(/Capture stopped/)).not.toBeNull()
  })
})

describe('Network — stopped capture snapshot (issue #6)', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
  })

  it('shows the last-capture metadata and enables Export after Stop', async () => {
    const STOPPED = {
      ...STATUS_IDLE,
      mode: 'stopped',
      interface: 'Wi-Fi',
      bpf_filter: 'udp port 5353',
      packets_buffered: 3,
      frames_buffered: 2,
      last_capture: {
        stopped_at: '2026-08-30T12:00:00Z',
        packets: 3,
        frames: 2,
        interface: 'Wi-Fi',
        bpf_filter: 'udp port 5353',
        pcap_path: null,
      },
    }
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: STOPPED }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      if (url === '/api/network/packets') {
        return {
          data: [
            {
              seq: 1,
              timestamp: '2026-08-30T11:59:59',
              length: 74,
              proto: 'udp',
              src: '127.0.0.1',
              dst: '127.0.0.1',
              sport: 50000,
              dport: 5353,
            },
          ],
        }
      }
      return { data: [] }
    })

    render(<Network />)

    await waitFor(() =>
      expect(screen.getByText(/It stays readable and exportable until/)).not.toBeNull(),
    )
    expect(screen.getAllByText(/3 packets/).length).toBeGreaterThan(0)
    expect(screen.getAllByText('127.0.0.1').length).toBeGreaterThan(0)

    const exportLink = screen.getByText('Export .pcap').closest('a') as HTMLAnchorElement
    expect(exportLink.getAttribute('href')).toBe('/api/network/export')
    expect(exportLink.className).not.toContain('pointer-events-none')

    const exportPcapngLink = screen.getByText('Export .pcapng').closest('a') as HTMLAnchorElement
    expect(exportPcapngLink.getAttribute('href')).toBe('/api/network/export?format=pcapng')
    expect(exportPcapngLink.className).not.toContain('pointer-events-none')
  })
})

describe('Network — passive LAN capture toggles, preset and visual filter', () => {
  const NEW_TOGGLES: [string, string][] = [
    ['IPv6/ICMPv6', 'ip6 or icmp6'],
    ['DNS', 'udp port 53 or tcp port 53 or udp port 5353 or udp port 5355'],
    ['DHCP/DHCPv6', 'udp port 67 or udp port 68 or udp port 546 or udp port 547'],
    ['SMB', 'tcp port 139 or tcp port 445'],
    ['STP', 'ether[12:2] <= 1500 and ether[14] = 0x42 and ether[15] = 0x42 and ether[16] = 0x03'],
    ['IGMP', 'igmp'],
  ]

  const ALL_LABELS = ['TCP', 'UDP', 'ICMP', 'ARP', ...NEW_TOGGLES.map(([label]) => label)]
  const ALL_BPF = [
    'tcp',
    'udp',
    'icmp',
    'arp',
    ...NEW_TOGGLES.map(([, bpf]) => bpf),
  ].join(' or ')

  const PACKETS = [
    { seq: 1, timestamp: '2026-12-23T10:00:00', length: 74, proto: 'tcp', src: '10.1.0.1', dst: '93.184.216.34', sport: 50000, dport: 443 },
    { seq: 2, timestamp: '2026-12-23T10:00:01', length: 80, proto: 'udp', service: 'dns', src: '10.1.0.2', dst: '8.8.8.8', sport: 53000, dport: 53 },
    { seq: 3, timestamp: '2026-12-23T10:00:02', length: 90, proto: 'udp', service: 'dhcpv6', src: 'fe80::1', dst: 'ff02::1:2', sport: 546, dport: 547 },
    { seq: 4, timestamp: '2026-12-23T10:00:03', length: 86, proto: 'icmpv6', src: 'fe80::2', dst: 'ff02::1', icmp_type: 134 },
    { seq: 5, timestamp: '2026-12-23T10:00:04', length: 64, proto: 'stp', src: 'aa:bb:cc:dd:ee:01', dst: '01:80:c2:00:00:00' },
    { seq: 6, timestamp: '2026-12-23T10:00:05', length: 60, proto: 'igmp', src: '10.1.0.3', dst: '224.0.0.1', igmp_type: 22 },
  ]

  const FRAMES = [
    { frame_type: 'dns', timestamp: '2026-12-23T10:00:01', data: { service: 'mdns', questions: [{ name: 'printer.local' }] }, five_tuple: null },
    { frame_type: 'dhcpv6', timestamp: '2026-12-23T10:00:02', data: { msg_type_name: 'Solicit', transaction_id: 'abcdef', client_duid: '0001000100010001' }, five_tuple: null },
    { frame_type: 'icmpv6', timestamp: '2026-12-23T10:00:03', data: { type_name: 'Router Advertisement', target: 'fe80::2' }, five_tuple: null },
    { frame_type: 'stp', timestamp: '2026-12-23T10:00:04', data: { bpdu_type_name: 'configuration', root_bridge_id: '8000.00:11:22:33:44:55', bridge_id: '8000.00:11:22:33:44:66', path_cost: 0, flags: { topology_change: true } }, five_tuple: null },
    { frame_type: 'igmp', timestamp: '2026-12-23T10:00:05', data: { type_name: 'membership_report_v3', groups: ['239.1.2.3'], records: [{ type: 'is_include' }] }, five_tuple: null },
    { frame_type: 'smb', timestamp: '2026-12-23T10:00:06', data: { aggregated: true, conn_id: 'conn-1234', dialect: 'SMB 3.1.1', message_count: 3, username: 'alice', shares: ['IPC$'] }, five_tuple: null },
  ]

  const STREAMS = [
    {
      stream_id: 's1',
      five_tuple: { src_ip: '192.168.1.59', dst_ip: '93.184.216.34', src_port: 54321, dst_port: 443, protocol: 6 },
      transport: 'tcp', frame_count: 12, start_time: '2026-12-23T10:00:00', last_seen: '2026-12-23T10:00:10', bytes_total: 4096, sni: 'example.com', link: null,
    },
    {
      stream_id: 's2',
      five_tuple: { src_ip: '192.168.1.59', dst_ip: '10.0.0.9', src_port: 5353, dst_port: 53, protocol: 17 },
      transport: 'udp', frame_count: 2, start_time: '2026-12-23T10:00:01', last_seen: '2026-12-23T10:00:02', bytes_total: 180, sni: null, link: null,
    },
  ]

  function mockLists() {
    vi.mocked(apiClient.get).mockImplementation(async (url: string) => {
      if (url === '/api/network/status') return { data: { ...STATUS_IDLE } }
      if (url === '/api/network/interfaces') return { data: INTERFACES }
      if (url === '/api/network/packets') return { data: PACKETS }
      if (url === '/api/network/frames') return { data: FRAMES }
      if (url === '/api/network/streams') return { data: STREAMS }
      return { data: [] }
    })
  }

  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    mockDefault()
  })

  it('keeps the six new LAN toggles off by default and adds each opt-in BPF token', async () => {
    render(<Network />)
    await waitFor(() =>
      expect(screen.getByText(/→ tcp or udp or icmp or arp/)).not.toBeNull(),
    )

    for (const [label] of NEW_TOGGLES) {
      expect((screen.getByRole('checkbox', { name: label }) as HTMLInputElement).checked).toBe(false)
    }

    for (const [label, token] of NEW_TOGGLES) {
      const checkbox = screen.getByRole('checkbox', { name: label }) as HTMLInputElement
      fireEvent.click(checkbox)
      await waitFor(() =>
        expect(screen.getByText(/→ /).textContent?.trim()).toBe(
          `→ tcp or udp or icmp or arp or ${token}`,
        ),
      )
      fireEvent.click(checkbox)
      await waitFor(() =>
        expect(screen.getByText(/→ /).textContent?.trim()).toBe('→ tcp or udp or icmp or arp'),
      )
    }
  })

  it('LAN protocols preset enables all ten toggles and sends the combined BPF', async () => {
    render(<Network />)
    await waitFor(() => screen.getByRole('combobox'))

    // Turn one default toggle off first: the preset must restore it too.
    fireEvent.click(screen.getByRole('checkbox', { name: 'ICMP' }))
    fireEvent.click(screen.getByRole('button', { name: 'LAN protocols' }))

    for (const label of ALL_LABELS) {
      expect((screen.getByRole('checkbox', { name: label }) as HTMLInputElement).checked).toBe(true)
    }
    await waitFor(() =>
      expect(screen.getByText(/→ /).textContent?.trim()).toBe(`→ ${ALL_BPF}`),
    )

    fireEvent.click(screen.getByText('Start Capture'))
    expect(apiClient.post).toHaveBeenCalledWith('/api/network/capture/start', {
      interface: 'auto',
      bpf_filter: ALL_BPF,
      pcap_path: null,
    })
  })

  it('filters loaded packets and frames by protocol chip without extra API calls', async () => {
    mockLists()
    render(<Network />)

    await waitFor(() => expect(screen.getByText('10.1.0.1')).not.toBeNull())
    await waitFor(() => expect(screen.getByText(/mDNS printer\.local/)).not.toBeNull())
    expect(screen.getByText(/DHCPv6 Solicit tx=abcdef/)).not.toBeNull()
    expect(screen.getByText(/ICMPv6 Router Advertisement target fe80::2/)).not.toBeNull()
    expect(screen.getByText(/STP configuration root 8000/)).not.toBeNull()
    expect(screen.getByText(/IGMPv3 report 239\.1\.2\.3/)).not.toBeNull()
    expect(screen.getByText(/SMB conn-1234 · 3 msgs · SMB 3\.1\.1 · alice · IPC\$/)).not.toBeNull()
    const callsBefore = vi.mocked(apiClient.get).mock.calls.length

    fireEvent.click(screen.getByRole('button', { name: 'dns' }))
    await waitFor(() => expect(screen.getByText('Packets (1/6)')).not.toBeNull())
    expect(screen.getByText('Decoded frames (1/6)')).not.toBeNull()
    expect(screen.getByText('10.1.0.2')).not.toBeNull()
    expect(screen.queryByText('10.1.0.1')).toBeNull()
    expect(screen.getByText(/mDNS printer\.local/)).not.toBeNull()
    expect(screen.queryByText(/ICMPv6 Router Advertisement/)).toBeNull()
    expect(screen.getByText('Streams (2)')).not.toBeNull()

    fireEvent.click(screen.getByRole('button', { name: 'dhcp' }))
    await waitFor(() => expect(screen.getByText('Packets (1/6)')).not.toBeNull())
    expect(screen.getByText('fe80::1')).not.toBeNull()
    expect(screen.getByText(/DHCPv6 Solicit tx=abcdef/)).not.toBeNull()
    expect(screen.queryByText(/mDNS printer\.local/)).toBeNull()

    fireEvent.click(screen.getByRole('button', { name: 'smb' }))
    await waitFor(() => expect(screen.getByText('Packets (0/6)')).not.toBeNull())
    expect(screen.getByText('No packets match the filter.')).not.toBeNull()
    expect(screen.getByText('Decoded frames (1/6)')).not.toBeNull()
    expect(screen.getByText(/SMB conn-1234/)).not.toBeNull()

    // Filtering is purely client-side over the loaded lists.
    expect(vi.mocked(apiClient.get).mock.calls.length).toBe(callsBefore)
  })

  it('filters loaded packets, frames and streams by free text; streams by IP or port', async () => {
    mockLists()
    render(<Network />)

    await waitFor(() => expect(screen.getByText('10.1.0.1')).not.toBeNull())
    const input = screen.getByLabelText('Visual filter text')

    fireEvent.change(input, { target: { value: 'fe80::2' } })
    await waitFor(() => expect(screen.getByText('Packets (1/6)')).not.toBeNull())
    expect(screen.getByText('Decoded frames (1/6)')).not.toBeNull()
    expect(screen.getAllByText('fe80::2').length).toBeGreaterThan(0)
    expect(screen.queryByText('10.1.0.1')).toBeNull()

    fireEvent.change(input, { target: { value: '10.0.0.9:53' } })
    await waitFor(() => expect(screen.getByText('Streams (1/2)')).not.toBeNull())
    expect(screen.getByText(/192\.168\.1\.59:5353 → 10\.0\.0\.9:53/)).not.toBeNull()
    expect(screen.queryByText(/93\.184\.216\.34:443/)).toBeNull()
    expect(screen.getByText('Packets (0/6)')).not.toBeNull()
    expect(screen.getByText('Decoded frames (0/6)')).not.toBeNull()

    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    await waitFor(() => expect(screen.getByText('Packets (6)')).not.toBeNull())
    expect(screen.getByText('Decoded frames (6)')).not.toBeNull()
    expect(screen.getByText('Streams (2)')).not.toBeNull()
  })
})
