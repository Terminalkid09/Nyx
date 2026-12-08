import { apiClient } from '../client'
import { InterceptorRule, InterceptedItem } from '../../types'

export async function fetchInterceptorRules(): Promise<InterceptorRule[]> {
  const { data } = await apiClient.get<InterceptorRule[]>('/api/interceptor/rules')
  return data
}

export async function createInterceptorRule(rule: Partial<InterceptorRule>): Promise<InterceptorRule> {
  const { data } = await apiClient.post<InterceptorRule>('/api/interceptor/rules', rule)
  return data
}

export async function updateInterceptorRule(id: string, rule: Partial<InterceptorRule>): Promise<InterceptorRule> {
  const { data } = await apiClient.put<InterceptorRule>(`/api/interceptor/rules/${id}`, rule)
  return data
}

export async function deleteInterceptorRule(id: string): Promise<void> {
  await apiClient.delete(`/api/interceptor/rules/${id}`)
}

export async function fetchInterceptorStatus(): Promise<{ enabled: boolean }> {
  const { data } = await apiClient.get('/api/interceptor/status')
  return data
}

export async function toggleInterceptor(): Promise<{ enabled: boolean }> {
  const { data } = await apiClient.post('/api/interceptor/toggle')
  return data
}

export async function fetchWebSocketIntercept(): Promise<{ enabled: boolean; url_pattern: string }> {
  const { data } = await apiClient.get('/api/interceptor/websocket')
  return data
}

export async function setWebSocketIntercept(enabled: boolean, urlPattern: string): Promise<{ enabled: boolean; url_pattern: string }> {
  const { data } = await apiClient.put('/api/interceptor/websocket', {
    enabled,
    url_pattern: urlPattern,
  })
  return data
}

export async function fetchPausedItems(): Promise<InterceptedItem[]> {
  const { data } = await apiClient.get<InterceptedItem[]>('/api/interceptor/paused')
  return data
}

export async function forwardItem(itemId: string, modifications?: { method?: string; url?: string; status?: number; headers?: Record<string, string>; body?: string }): Promise<void> {
  await apiClient.post(`/api/interceptor/forward/${itemId}`, modifications || {})
}

export async function dropItem(itemId: string): Promise<void> {
  await apiClient.post(`/api/interceptor/drop/${itemId}`)
}

export async function forwardAll(): Promise<{ forwarded: number }> {
  const { data } = await apiClient.post('/api/interceptor/forward-all')
  return data
}

export async function dropAll(): Promise<{ dropped: number }> {
  const { data } = await apiClient.post('/api/interceptor/drop-all')
  return data
}
