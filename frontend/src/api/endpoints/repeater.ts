import { apiClient } from '../client'

export interface RepeaterTab {
  id: string
  name: string
  created_at: string
  history_count: number
}

export interface RedirectHop {
  url: string
  status: number | null
  location: string | null
}

export interface RepeaterResponse {
  status: number | null
  headers: Record<string, string>
  body: string | null
  time_ms: number
  http_version?: string | null
  redirect_chain?: RedirectHop[]
  set_cookie?: string[]
  cookies?: Record<string, string>
  timing?: Record<string, unknown>
  error?: string | null
  error_kind?: string | null
  backend?: string | null
  raw_request?: string | null
  raw_response?: string | null
  record_id?: string | null
}

export interface RequestOptions {
  http_version?: 'auto' | '1.1' | '2'
  follow_redirects?: boolean
  verify_tls?: boolean
  timeout?: number
  proxy?: string
  impersonate?: string
  use_cookies?: boolean
  stealth?: boolean
  parent_id?: string
}

export interface HistoryEntry {
  method: string
  url: string
  headers: Record<string, string>
  body: string | null
  response_status: number | null
  response_headers: Record<string, string> | null
  response_body: string | null
  time_ms: number | null
  timestamp: string
}

export async function sendRequest(
  method: string,
  url: string,
  headers?: Record<string, string>,
  body?: string,
  sessionId?: string,
  options?: RequestOptions,
): Promise<RepeaterResponse> {
  const { data } = await apiClient.post<RepeaterResponse>('/api/repeater/send', {
    method,
    url,
    headers: headers || {},
    body: body || null,
    session_id: sessionId,
    http_version: options?.http_version || 'auto',
    follow_redirects: options?.follow_redirects ?? false,
    verify_tls: options?.verify_tls ?? false,
    timeout: options?.timeout ?? 30,
    proxy: options?.proxy || undefined,
    impersonate: options?.impersonate || undefined,
    use_cookies: options?.use_cookies ?? true,
    stealth: options?.stealth ?? false,
    parent_id: options?.parent_id,
  })
  return data
}

export async function fetchTabs(): Promise<RepeaterTab[]> {
  const { data } = await apiClient.get<RepeaterTab[]>('/api/repeater/tabs')
  return data
}

export async function createTab(name?: string, requestData?: { method: string; url: string; headers: Record<string, string>; body?: string }): Promise<RepeaterTab> {
  const { data } = await apiClient.post<RepeaterTab>('/api/repeater/tabs', {
    name: name || 'Untitled',
    request_data: requestData || null,
  })
  return data
}

export async function closeTab(id: string): Promise<void> {
  await apiClient.delete(`/api/repeater/tabs/${id}`)
}

export async function fetchTabHistory(id: string): Promise<HistoryEntry[]> {
  const { data } = await apiClient.get<HistoryEntry[]>(`/api/repeater/tabs/${id}/history`)
  return data
}
