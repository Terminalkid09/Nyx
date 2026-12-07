import { apiClient } from '../client'
import type { NyxRequest } from '../../types'

export interface WorkbenchRecord extends NyxRequest {
  source: string
  parent_id: string | null
  raw_request: string | null
  raw_response: string | null
  redirect_chain: { url: string; status: number | null; location: string | null }[] | null
  set_cookie: string[] | null
  timing: Record<string, unknown> | null
  proxy_used: string | null
  tls_alpn: string | null
  response_http_version: string | null
}

export interface WorkbenchHistoryResponse {
  items: WorkbenchRecord[]
  total: number
  page: number
  per_page: number
}

export interface HistoryFilters {
  session_id?: string
  source?: string
  host?: string
  method?: string
  status?: number
  search?: string
  page?: number
  per_page?: number
}

export async function fetchHistory(filters: HistoryFilters): Promise<WorkbenchHistoryResponse> {
  const { data } = await apiClient.get<WorkbenchHistoryResponse>('/api/workbench/history', {
    params: filters,
  })
  return data
}

export async function fetchRecord(id: string): Promise<WorkbenchRecord> {
  const { data } = await apiClient.get<WorkbenchRecord>(`/api/workbench/records/${id}`)
  return data
}

export async function replayRecord(id: string): Promise<{ record_id: string | null }> {
  const { data } = await apiClient.post(`/api/workbench/records/${id}/replay`)
  return data
}

export async function fetchCapabilities(): Promise<{
  httpx: boolean
  curl_cffi: boolean
  http2: boolean
  tls_impersonation: boolean
  max_body_bytes: number
}> {
  const { data } = await apiClient.get('/api/workbench/capabilities')
  return data
}
