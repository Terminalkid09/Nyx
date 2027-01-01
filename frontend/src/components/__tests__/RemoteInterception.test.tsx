import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, cleanup, waitFor, fireEvent } from '@testing-library/react'

let providerEntries: any[] = [
  {
    provider_id: 'wireguard',
    state: 'idle',
    active: false,
    capabilities: { supported: true, kill_switch: true, interface: 'wg0' },
    rollback_pending: false,
  },
  {
    provider_id: 'openwrt',
    state: 'idle',
    active: false,
    capabilities: { supported: true, kill_switch: true },
    rollback_pending: false,
  },
]

let statusByProvider: Record<string, any> = {
  wireguard: {
    provider_id: 'wireguard',
    state: 'idle',
    session_id: null,
    remote_session_id: null,
    active: false,
    targets: [],
    capabilities: { supported: true, kill_switch: true, interface: 'wg0' },
    rollback_pending: false,
    warnings: [],
    error_code: null,
    error: null,
  },
  openwrt: {
    provider_id: 'openwrt',
    state: 'idle',
    session_id: null,
    remote_session_id: null,
    active: false,
    targets: [],
    capabilities: { supported: true, kill_switch: true },
    rollback_pending: false,
    warnings: [],
    error_code: null,
    error: null,
  },
}

let sessionsData: any[] = []
let roeProfilesData: any[] = [
  {
    id: 'roe-1',
    name: 'lab RoE',
    targets: ['198.51.100.0/24'],
    exclusions: [],
    ports: [80, 443],
    protocols: ['tcp'],
    window_start: null,
    window_end: null,
    max_peers: 2,
    max_sessions: 2,
    active: true,
    signature_valid: true,
    created_at: '2026-12-25T10:00:00Z',
  },
]
let scopeRulesData: any[] = []
let routersData: any[] = [
  {
    name: 'e2e-router',
    host: '127.0.0.1',
    port: 2222,
    username: 'root',
    auth_mode: 'password',
    has_password: true,
    has_private_key: false,
  },
]

const STARTED_OPENWRT = {
  provider_id: 'openwrt',
  state: 'active',
  session_id: '00000000-0000-0000-0000-000000000001',
  remote_session_id: 'remote-1',
  active: true,
  targets: ['203.0.113.10/32'],
  capabilities: { supported: true, kill_switch: true, mode: 'redirect' },
  rollback_pending: false,
  warnings: [],
  error_code: null,
  error: null,
}

const STOPPED_OPENWRT = {
  ...STARTED_OPENWRT,
  state: 'stopped',
  active: false,
  warnings: [],
}

const STARTED_WIREGUARD = {
  provider_id: 'wireguard',
  state: 'active',
  session_id: '00000000-0000-0000-0000-000000000001',
  remote_session_id: 'remote-wg',
  active: true,
  targets: ['198.51.100.10/32'],
  capabilities: { supported: true, kill_switch: true, interface: 'wg0' },
  rollback_pending: false,
  warnings: [],
  error_code: null,
  error: null,
}

vi.mock('../../api/client', () => {
  return {
    apiClient: {
      get: vi.fn(),
      post: vi.fn(),
      delete: vi.fn(),
    },
  }
})

import { apiClient } from '../../api/client'
import { RemoteInterception } from '../RemoteInterception/RemoteInterception'

function installDefaultMocks() {
  vi.mocked(apiClient.get).mockImplementation(async (url: string, config?: any) => {
    if (url === '/api/sessions') return { data: [] }
    if (url === '/api/remote-interception/providers') return { data: { providers: providerEntries } }
    if (url === '/api/remote-interception/status') {
      const providerId = config?.params?.provider_id ?? 'wireguard'
      return { data: statusByProvider[providerId] ?? statusByProvider.wireguard }
    }
    if (url === '/api/remote-interception/sessions') return { data: { sessions: sessionsData } }
    if (url === '/api/remote-interception/roe') return { data: { profiles: roeProfilesData } }
    if (url === '/api/remote-interception/scope') return { data: { rules: scopeRulesData } }
    if (url === '/api/remote-interception/routers') return { data: { routers: routersData } }
    return { data: {} }
  })
  vi.mocked(apiClient.post).mockResolvedValue({ data: {} } as any)
  vi.mocked(apiClient.delete).mockResolvedValue({ data: {} } as any)
}

async function renderPage() {
  render(<RemoteInterception />)
  await screen.findByRole('heading', { name: 'Remote Interception' })
  await waitFor(() => expect((screen.getByLabelText('Provider') as HTMLSelectElement).options.length).toBe(2))
  await waitFor(() => expect(screen.getByText(/e2e-router/)).not.toBeNull())
}

describe('RemoteInterception — UI', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    providerEntries = [
      {
        provider_id: 'wireguard',
        state: 'idle',
        active: false,
        capabilities: { supported: true, kill_switch: true, interface: 'wg0' },
        rollback_pending: false,
      },
      {
        provider_id: 'openwrt',
        state: 'idle',
        active: false,
        capabilities: { supported: true, kill_switch: true },
        rollback_pending: false,
      },
    ]
    statusByProvider = {
      wireguard: {
        provider_id: 'wireguard',
        state: 'idle',
        session_id: null,
        remote_session_id: null,
        active: false,
        targets: [],
        capabilities: { supported: true, kill_switch: true, interface: 'wg0' },
        rollback_pending: false,
        warnings: [],
        error_code: null,
        error: null,
      },
      openwrt: {
        provider_id: 'openwrt',
        state: 'idle',
        session_id: null,
        remote_session_id: null,
        active: false,
        targets: [],
        capabilities: { supported: true, kill_switch: true },
        rollback_pending: false,
        warnings: [],
        error_code: null,
        error: null,
      },
    }
    sessionsData = []
    roeProfilesData = [
      {
        id: 'roe-1',
        name: 'lab RoE',
        targets: ['198.51.100.0/24'],
        exclusions: [],
        ports: [80, 443],
        protocols: ['tcp'],
        window_start: null,
        window_end: null,
        max_peers: 2,
        max_sessions: 2,
        active: true,
        signature_valid: true,
        created_at: '2026-12-25T10:00:00Z',
      },
    ]
    scopeRulesData = []
    routersData = [
      {
        name: 'e2e-router',
        host: '127.0.0.1',
        port: 2222,
        username: 'root',
        auth_mode: 'password',
        has_password: true,
        has_private_key: false,
      },
    ]
    installDefaultMocks()
  })

  it('renders the provider selector, signed network RoE, router list and kill switch notice', async () => {
    await renderPage()
    const providerSelect = screen.getByLabelText('Provider') as HTMLSelectElement
    expect(providerSelect.value).toBe('wireguard')
    expect(screen.getByText('Kill switch')).not.toBeNull()
    expect(screen.getByText('always on')).not.toBeNull()
    const roeSelect = screen.getByLabelText('Network RoE profile') as HTMLSelectElement
    expect(roeSelect.value).toBe('roe-1')
    expect(screen.getByRole('option', { name: 'lab RoE' })).not.toBeNull()
    expect(screen.getByRole('heading', { name: 'Network scope rules' })).not.toBeNull()
    expect(screen.getByRole('heading', { name: 'Network Rules of Engagement' })).not.toBeNull()
    expect(screen.getByRole('heading', { name: 'OpenWrt router profiles' })).not.toBeNull()
    expect(screen.getByRole('heading', { name: 'Remote sessions' })).not.toBeNull()
    expect(apiClient.get).toHaveBeenCalledWith('/api/remote-interception/providers')
  })

  it('switches to OpenWrt fields, starts a redirect session and stops it', async () => {
    statusByProvider.openwrt = {
      ...statusByProvider.openwrt,
      capabilities: { supported: true, kill_switch: true, mode: 'redirect' },
    }
    let active = false
    vi.mocked(apiClient.post).mockImplementation(async (url: string) => {
      if (url === '/api/remote-interception/start') {
        active = true
        statusByProvider.openwrt = STARTED_OPENWRT
        sessionsData = [
          {
            id: 'remote-1',
            provider_id: 'openwrt',
            session_id: '00000000-0000-0000-0000-000000000001',
            roe_profile_id: 'roe-1',
            status: 'active',
            targets: ['203.0.113.10/32'],
            provider_config: { mode: 'redirect', kill_switch: true },
            error_code: null,
            error: null,
            rollback_pending: false,
            journal: [],
            created_at: '2026-12-25T10:00:00Z',
            started_at: '2026-12-25T10:00:00Z',
            stopped_at: null,
          },
        ]
        return { data: STARTED_OPENWRT }
      }
      if (url === '/api/remote-interception/stop') {
        active = false
        statusByProvider.openwrt = STOPPED_OPENWRT
        return { data: STOPPED_OPENWRT }
      }
      return { data: {} }
    })
    vi.mocked(apiClient.get).mockImplementation(async (url: string, config?: any) => {
      if (url === '/api/sessions') return { data: [] }
      if (url === '/api/remote-interception/providers') return { data: { providers: providerEntries } }
      if (url === '/api/remote-interception/status') {
        return {
          data:
            config?.params?.provider_id === 'openwrt'
              ? active
                ? STARTED_OPENWRT
                : statusByProvider.openwrt
              : statusByProvider.wireguard,
        }
      }
      if (url === '/api/remote-interception/sessions') return { data: { sessions: sessionsData } }
      if (url === '/api/remote-interception/roe') return { data: { profiles: roeProfilesData } }
      if (url === '/api/remote-interception/scope') return { data: { rules: scopeRulesData } }
      if (url === '/api/remote-interception/routers') return { data: { routers: routersData } }
      return { data: {} }
    })

    await renderPage()
    fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'openwrt' } })
    await screen.findByLabelText('Router profile')
    expect((screen.getByLabelText('Router profile') as HTMLSelectElement).value).toBe('e2e-router')

    fireEvent.change(screen.getByLabelText('Network RoE profile'), { target: { value: 'roe-1' } })
    fireEvent.change(screen.getByLabelText('Targets'), { target: { value: '203.0.113.10/32' } })
    fireEvent.change(screen.getByLabelText('Ports'), { target: { value: '80, 443' } })
    fireEvent.click(screen.getByRole('checkbox', { name: 'TCP' }))
    fireEvent.change(screen.getByLabelText('Mode'), { target: { value: 'redirect' } })
    fireEvent.change(screen.getByLabelText('LAN interface'), { target: { value: 'br-lan' } })
    fireEvent.change(screen.getByLabelText('Nyx endpoint'), { target: { value: '192.0.2.50' } })
    fireEvent.change(screen.getByLabelText('Redirect port'), { target: { value: '8082' } })

    fireEvent.click(screen.getByRole('button', { name: /Start Remote Interception/ }))
    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith(
        '/api/remote-interception/start',
        {
          session_id: '00000000-0000-0000-0000-000000000001',
          roe_profile_id: 'roe-1',
          provider_id: 'openwrt',
          targets: ['203.0.113.10/32'],
          ports: [80, 443],
          protocols: ['tcp'],
          peer_count: 1,
          options: {
            router_ref: 'e2e-router',
            mode: 'redirect',
            lan_interface: 'br-lan',
            nyx_endpoint: '192.0.2.50',
            redirect_port: 8082,
          },
        },
        { timeout: 60000 },
      ),
    )
    await waitFor(() => expect(screen.getByTestId('remote-status-state').textContent).toBe('active'))
    const stopButton = await screen.findByRole('button', { name: /Stop Remote Interception/ })
    fireEvent.click(stopButton)
    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith(
        '/api/remote-interception/stop',
        {
          session_id: '00000000-0000-0000-0000-000000000001',
          provider_id: 'openwrt',
          remote_session_id: 'remote-1',
          reason: 'operator stopped remote interception',
        },
        { timeout: 60000 },
      ),
    )
    await waitFor(() => expect(screen.getByText('Remote session stopped')).not.toBeNull())
  })

  it('shows the unsupported reason and disables Start when the provider is unavailable', async () => {
    providerEntries[1] = {
      ...providerEntries[1],
      capabilities: { supported: false, kill_switch: true, reason: 'nft is not available' },
    }
    installDefaultMocks()
    await renderPage()
    fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'openwrt' } })
    const note = await screen.findByTestId('provider-unsupported')
    expect(note.textContent).toContain('nft is not available')
    const start = screen.getByRole('button', { name: /Start Remote Interception/ }) as HTMLButtonElement
    expect(start.disabled).toBe(true)
    expect(apiClient.post).not.toHaveBeenCalled()
  })

  it('blocks client-side invalid forms without posting', async () => {
    await renderPage()
    fireEvent.change(screen.getByLabelText('Network RoE profile'), { target: { value: '' } })
    fireEvent.click(screen.getByRole('button', { name: /Start Remote Interception/ }))
    expect((await screen.findByTestId('remote-start-error')).textContent).toContain(
      'Select an active network RoE profile',
    )
    fireEvent.change(screen.getByLabelText('Network RoE profile'), { target: { value: 'roe-1' } })
    fireEvent.change(screen.getByLabelText('Targets'), { target: { value: '198.51.100.10/32' } })
    fireEvent.change(screen.getByLabelText('Ports'), { target: { value: 'not-a-port' } })
    fireEvent.click(screen.getByRole('button', { name: /Start Remote Interception/ }))
    await waitFor(() =>
      expect(screen.getByTestId('remote-start-error').textContent).toContain('Invalid port: not-a-port'),
    )
    expect(apiClient.post).not.toHaveBeenCalled()
  })

  it('shows sessions with pending rollback and confirms rollback', async () => {
    sessionsData = [
      {
        id: 'remote-pending',
        provider_id: 'openwrt',
        session_id: '00000000-0000-0000-0000-000000000001',
        roe_profile_id: 'roe-1',
        status: 'needs_rollback',
        targets: ['203.0.113.10/32'],
        provider_config: { mode: 'redirect', kill_switch: true },
        error_code: 'remote_rollback_required',
        error: null,
        rollback_pending: true,
        journal: [{ resource_type: 'router_nft_table', status: 'applied', error: null }],
        created_at: '2026-12-25T10:00:00Z',
        started_at: '2026-12-25T10:00:00Z',
        stopped_at: null,
      },
    ]
    vi.mocked(apiClient.post).mockImplementation(async (url: string) => {
      if (url === '/api/remote-interception/rollback/remote-pending/confirm') {
        sessionsData = []
        return { data: { confirmed: true, failures: [], pending_steps: 0 } }
      }
      return { data: {} }
    })
    await renderPage()
    const confirm = await screen.findByRole('button', {
      name: 'Confirm rollback for session remote-pending',
    })
    fireEvent.click(confirm)
    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith(
        '/api/remote-interception/rollback/remote-pending/confirm',
        undefined,
        { timeout: 60000 },
      ),
    )
    await waitFor(() =>
      expect(screen.getByText('Rollback confirmed: all pending steps were reverted')).not.toBeNull(),
    )
    expect(screen.getByText('No remote sessions for this engagement yet.')).not.toBeNull()
  })

  it('loads and hides the WireGuard peer config on demand', async () => {
    statusByProvider.wireguard = STARTED_WIREGUARD
    vi.mocked(apiClient.get).mockImplementation(async (url: string, config?: any) => {
      if (url === '/api/sessions') return { data: [] }
      if (url === '/api/remote-interception/providers') return { data: { providers: providerEntries } }
      if (url === '/api/remote-interception/status') return { data: statusByProvider[config?.params?.provider_id ?? 'wireguard'] }
      if (url === '/api/remote-interception/sessions') return { data: { sessions: sessionsData } }
      if (url === '/api/remote-interception/roe') return { data: { profiles: roeProfilesData } }
      if (url === '/api/remote-interception/scope') return { data: { rules: scopeRulesData } }
      if (url === '/api/remote-interception/routers') return { data: { routers: routersData } }
      if (url === '/api/remote-interception/sessions/remote-wg/peer-config') {
        return { data: { config: '[Interface]\nPrivateKey = TEST-PEER-KEY\n' } }
      }
      return { data: {} }
    })
    await renderPage()
    fireEvent.click(await screen.findByRole('button', { name: /Show peer config/ }))
    const pre = await screen.findByTestId('remote-peer-config')
    expect(pre.textContent).toContain('TEST-PEER-KEY')
    expect(apiClient.get).toHaveBeenCalledWith('/api/remote-interception/sessions/remote-wg/peer-config')
    fireEvent.click(screen.getByRole('button', { name: /Hide peer config/ }))
    await waitFor(() => expect(screen.queryByTestId('remote-peer-config')).toBeNull())
  })

  it('creates scope rules, signed network RoE and router profiles, and detects router capabilities', async () => {
    const createdScope = {
      id: 'rule-1',
      session_id: '00000000-0000-0000-0000-000000000001',
      enabled: true,
      name: 'lab include',
      rule_type: 'include',
      cidr: '198.51.100.10/32',
      ports: [443],
      protocols: ['tcp'],
      order: 0,
      created_at: '2026-12-25T10:00:00Z',
    }
    const createdRoe = {
      ...roeProfilesData[0],
      id: 'roe-2',
      name: 'second RoE',
    }
    const createdRouter = {
      name: 'lab-router',
      host: '127.0.0.1',
      port: 2222,
      username: 'root',
      auth_mode: 'password',
      has_password: true,
      has_private_key: false,
    }
    vi.mocked(apiClient.post).mockImplementation(async (url: string, _body?: any) => {
      if (url === '/api/remote-interception/scope') {
        scopeRulesData = [createdScope]
        return { data: createdScope }
      }
      if (url === '/api/remote-interception/roe') {
        roeProfilesData = [...roeProfilesData, createdRoe]
        return { data: createdRoe }
      }
      if (url === '/api/remote-interception/routers') {
        routersData = [...routersData, createdRouter]
        return { data: createdRouter }
      }
      if (url === '/api/remote-interception/routers/lab-router/capabilities') {
        return { data: { supported: true, openwrt: true, redirect: true, span: true, release: 'OpenWrt 24.10', reason: '' } }
      }
      return { data: {} }
    })
    await renderPage()

    fireEvent.change(screen.getByLabelText('Scope rule name'), { target: { value: 'lab include' } })
    fireEvent.change(screen.getByLabelText('Scope CIDR'), { target: { value: '198.51.100.10/32' } })
    fireEvent.change(screen.getByLabelText('Scope ports'), { target: { value: '443' } })
    fireEvent.change(screen.getByLabelText('Scope protocols'), { target: { value: 'tcp' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add scope rule' }))
    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith(
        '/api/remote-interception/scope',
        {
          session_id: '00000000-0000-0000-0000-000000000001',
          name: 'lab include',
          rule_type: 'include',
          cidr: '198.51.100.10/32',
          ports: [443],
          protocols: ['tcp'],
          enabled: true,
          order: 0,
        },
      ),
    )
    await waitFor(() => expect(screen.getByText(/lab include · 198\.51\.100\.10\/32/)).not.toBeNull())

    fireEvent.change(screen.getByLabelText('Network RoE name'), { target: { value: 'second RoE' } })
    fireEvent.change(screen.getByLabelText('RoE targets'), { target: { value: '198.51.100.0/24' } })
    fireEvent.change(screen.getByLabelText('RoE ports'), { target: { value: '80, 443' } })
    fireEvent.change(screen.getByLabelText('RoE protocols'), { target: { value: 'tcp' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create network RoE' }))
    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith('/api/remote-interception/roe', {
        name: 'second RoE',
        targets: ['198.51.100.0/24'],
        exclusions: [],
        ports: [80, 443],
        protocols: ['tcp'],
        max_peers: 1,
        max_sessions: 1,
      }),
    )
    await waitFor(() => expect(screen.getByText('Network RoE profile created and signed')).not.toBeNull())

    fireEvent.change(screen.getByLabelText('Router profile name'), { target: { value: 'lab-router' } })
    fireEvent.change(screen.getByLabelText('Router host'), { target: { value: '127.0.0.1' } })
    fireEvent.change(screen.getByLabelText('SSH port'), { target: { value: '2222' } })
    fireEvent.change(screen.getByLabelText('Pinned host key'), {
      target: { value: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest' },
    })
    fireEvent.change(screen.getByLabelText('SSH password'), { target: { value: 'router-secret' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save router profile' }))
    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith('/api/remote-interception/routers', {
        name: 'lab-router',
        host: '127.0.0.1',
        port: 2222,
        username: 'root',
        host_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest',
        password: 'router-secret',
        private_key: null,
      }),
    )
    expect(screen.queryByDisplayValue('router-secret')).toBeNull()

    fireEvent.click(screen.getByRole('button', { name: 'Detect capabilities for lab-router' }))
    await waitFor(() => expect(screen.getByText(/OpenWrt 24\.10 · redirect supported · SPAN supported/)).not.toBeNull())
    expect(apiClient.post).toHaveBeenCalledWith(
      '/api/remote-interception/routers/lab-router/capabilities',
      undefined,
      { timeout: 60000 },
    )
  })
})
