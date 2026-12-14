import { apiClient } from '../client'

export interface OastToken {
  token: string
  subdomain: string
  dns_payload: string
  http_payload: string
  log4shell_payload: string
  ssrf_payload: string
  api_callback_url: string
}

export interface OastInteraction {
  id: string
  token: string
  interaction_type: string
  source_ip: string
  received_at: string
  raw_payload?: string | null
  method?: string | null
  url?: string | null
}

export async function generateOastToken(): Promise<OastToken> {
  const { data } = await apiClient.get<OastToken>('/api/collaborator/generate-token')
  return data
}

export async function fetchOastInteractions(token?: string): Promise<OastInteraction[]> {
  const { data } = await apiClient.get<OastInteraction[]>('/api/collaborator/interactions', {
    params: token ? { token } : undefined,
  })
  return data
}
