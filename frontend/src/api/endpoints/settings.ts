import { apiClient } from '../client'

export interface ProxySettings {
  host: string; port: number; mode: string
}

export interface AllSettings {
  proxy: ProxySettings; api_host: string; api_port: number
}

export interface StealthProfileInfo {
  min_interval_ms: number
  jitter_ms: number
  rotate_headers: boolean
  adaptive_backoff: boolean
  description: string
}

export interface StealthState {
  profile: 'off' | 'balanced' | 'paranoid'
  available_profiles: Record<string, StealthProfileInfo>
  stats: {
    requests_paced: number
    sleep_seconds: number
    blocked_responses: number
    backoffs: number
    header_sets: number
  }
  hosts_tracked: number
  ua_client_hints: number
  browser_profiles: number
}

export interface StealthPreview {
  profile: string
  headers: Record<string, string>
  added: Record<string, string>
}

export async function getStealth(): Promise<StealthState> {
  const r = await apiClient.get('/api/stealth')
  return r.data
}

export async function updateStealth(profile: string): Promise<StealthState> {
  const r = await apiClient.put('/api/stealth', { profile })
  return r.data
}

export async function previewStealth(headers: Record<string, string> = {}): Promise<StealthPreview> {
  const r = await apiClient.post('/api/stealth/preview', { headers })
  return r.data
}

export async function getAllSettings(): Promise<AllSettings> {
  const r = await apiClient.get('/api/settings/')
  return r.data
}

export async function getProxySettings(): Promise<ProxySettings> {
  const r = await apiClient.get('/api/settings/proxy')
  return r.data
}

export async function updateProxySettings(s: ProxySettings): Promise<ProxySettings> {
  const r = await apiClient.put('/api/settings/proxy', s)
  return r.data
}
