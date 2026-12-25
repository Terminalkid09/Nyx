import { apiClient } from '../client'

export interface RemoteCapabilities {
  [key: string]: boolean | string
}

export interface RemoteStatus {
  provider_id: string
  state: string
  session_id: string | null
  remote_session_id: string | null
  active: boolean
  targets: string[]
  capabilities: RemoteCapabilities
  rollback_pending: boolean
  warnings: string[]
  error_code: string | null
  error: string | null
}

export interface RemoteProviderEntry extends Partial<RemoteStatus> {
  provider_id: string
  state: string
  active: boolean
  capabilities: RemoteCapabilities
  rollback_pending: boolean
}

export interface NetworkScopeRule {
  id: string
  session_id: string | null
  enabled: boolean
  name: string
  rule_type: 'include' | 'exclude'
  cidr: string
  ports: number[]
  protocols: string[]
  order: number
  created_at: string | null
}

export interface NetworkScopeRuleInput {
  session_id: string
  name: string
  rule_type: 'include' | 'exclude'
  cidr: string
  ports: number[]
  protocols: string[]
  enabled?: boolean
  order?: number
}

export interface NetworkRoEProfile {
  id: string
  name: string
  targets: string[]
  exclusions: string[]
  ports: number[]
  protocols: string[]
  window_start: string | null
  window_end: string | null
  max_peers: number
  max_sessions: number
  active: boolean
  signature_valid: boolean
  created_at: string | null
}

export interface NetworkRoEInput {
  name: string
  targets: string[]
  exclusions: string[]
  ports: number[]
  protocols: string[]
  window_start?: string | null
  window_end?: string | null
  max_peers: number
  max_sessions: number
}

export interface RouterProfile {
  name: string
  host: string
  port: number
  username: string
  auth_mode: string
  has_password: boolean
  has_private_key: boolean
}

export interface RouterProfileInput {
  name?: string
  host: string
  port: number
  username: string
  host_key: string
  password?: string | null
  private_key?: string | null
}

export interface RouterCapabilities {
  supported: boolean
  openwrt: boolean
  redirect: boolean
  span: boolean
  release: string
  reason: string
}

export interface RemoteSessionItem {
  id: string
  provider_id: string
  session_id: string
  roe_profile_id: string | null
  status: string
  targets: string[]
  provider_config: Record<string, unknown>
  error_code: string | null
  error: string | null
  rollback_pending: boolean
  journal: Array<{ resource_type: string; status: string; error: string | null }>
  created_at: string | null
  started_at: string | null
  stopped_at: string | null
}

export interface RemoteStartPayload {
  session_id: string
  roe_profile_id: string
  provider_id: string
  targets: string[]
  ports?: number[] | null
  protocols?: string[] | null
  peer_count?: number
  options: Record<string, unknown>
}

export interface RemoteStopPayload {
  session_id: string
  provider_id: string
  remote_session_id?: string | null
  reason?: string | null
}

export interface RollbackConfirmResult {
  confirmed: boolean
  failures?: string[]
  pending_steps?: number
  reason?: string
}

const REMOTE_TIMEOUT = 60000

export function errorDetail(error: any, fallback = 'Request failed'): string {
  const detail = error?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail.map((item) => item?.msg || JSON.stringify(item)).join('; ')
  }
  return error?.message || fallback
}

export async function listRemoteProviders(): Promise<RemoteProviderEntry[]> {
  const { data } = await apiClient.get('/api/remote-interception/providers')
  return data.providers ?? []
}

export async function getRemoteStatus(
  providerId: string,
  sessionId?: string,
): Promise<RemoteStatus> {
  const { data } = await apiClient.get<RemoteStatus>('/api/remote-interception/status', {
    params: {
      provider_id: providerId,
      ...(sessionId ? { session_id: sessionId } : {}),
    },
  })
  return data
}

export async function startRemoteInterception(payload: RemoteStartPayload): Promise<RemoteStatus> {
  const { data } = await apiClient.post<RemoteStatus>('/api/remote-interception/start', payload, {
    timeout: REMOTE_TIMEOUT,
  })
  return data
}

export async function stopRemoteInterception(payload: RemoteStopPayload): Promise<RemoteStatus> {
  const { data } = await apiClient.post<RemoteStatus>('/api/remote-interception/stop', payload, {
    timeout: REMOTE_TIMEOUT,
  })
  return data
}

export async function listRemoteSessions(sessionId?: string, limit = 20): Promise<RemoteSessionItem[]> {
  const { data } = await apiClient.get('/api/remote-interception/sessions', {
    params: { limit, ...(sessionId ? { session_id: sessionId } : {}) },
  })
  return data.sessions ?? []
}

export async function confirmRemoteRollback(remoteSessionId: string): Promise<RollbackConfirmResult> {
  const { data } = await apiClient.post<RollbackConfirmResult>(
    `/api/remote-interception/rollback/${remoteSessionId}/confirm`,
    undefined,
    { timeout: REMOTE_TIMEOUT },
  )
  return data
}

export async function getRemotePeerConfig(remoteSessionId: string): Promise<string> {
  const { data } = await apiClient.get(`/api/remote-interception/sessions/${remoteSessionId}/peer-config`)
  return data.config ?? ''
}

export async function listScopeRules(sessionId: string): Promise<NetworkScopeRule[]> {
  const { data } = await apiClient.get('/api/remote-interception/scope', {
    params: { session_id: sessionId },
  })
  return data.rules ?? []
}

export async function createScopeRule(input: NetworkScopeRuleInput): Promise<NetworkScopeRule> {
  const { data } = await apiClient.post<NetworkScopeRule>('/api/remote-interception/scope', input)
  return data
}

export async function deleteScopeRule(ruleId: string): Promise<void> {
  await apiClient.delete(`/api/remote-interception/scope/${ruleId}`)
}

export async function listNetworkRoe(): Promise<NetworkRoEProfile[]> {
  const { data } = await apiClient.get('/api/remote-interception/roe')
  return data.profiles ?? []
}

export async function createNetworkRoe(input: NetworkRoEInput): Promise<NetworkRoEProfile> {
  const { data } = await apiClient.post<NetworkRoEProfile>('/api/remote-interception/roe', input)
  return data
}

export async function setNetworkRoeActive(profileId: string, active: boolean): Promise<NetworkRoEProfile> {
  const { data } = await apiClient.post<NetworkRoEProfile>(
    `/api/remote-interception/roe/${profileId}/${active ? 'activate' : 'deactivate'}`,
  )
  return data
}

export async function deleteNetworkRoe(profileId: string): Promise<void> {
  await apiClient.delete(`/api/remote-interception/roe/${profileId}`)
}

export async function listRouters(): Promise<RouterProfile[]> {
  const { data } = await apiClient.get('/api/remote-interception/routers')
  return data.routers ?? []
}

export async function createRouterProfile(input: RouterProfileInput & { name: string }): Promise<RouterProfile> {
  const { data } = await apiClient.post<RouterProfile>('/api/remote-interception/routers', input)
  return data
}

export async function detectRouterCapabilities(name: string): Promise<RouterCapabilities> {
  const { data } = await apiClient.post<RouterCapabilities>(
    `/api/remote-interception/routers/${encodeURIComponent(name)}/capabilities`,
    undefined,
    { timeout: REMOTE_TIMEOUT },
  )
  return data
}

export async function deleteRouterProfile(name: string): Promise<void> {
  await apiClient.delete(`/api/remote-interception/routers/${encodeURIComponent(name)}`)
}
