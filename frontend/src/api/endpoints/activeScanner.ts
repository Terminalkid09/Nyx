import { apiClient } from '../client'

export interface ScanQueueJob {
  id: string
  session_id: string
  scan_type: string
  target_url: string | null
  status: 'pending' | 'running' | 'done' | 'cancelled' | 'failed' | string
  progress: number
  total_tasks: number
  completed_tasks: number
  results: any[]
  result_count: number
  error: string | null
  created_at: string
  started_at: string | null
  completed_at: string | null
}

export interface ActiveScanPayload {
  base_request: Record<string, unknown>
  target_params: string[]
  checks: string[]
  depth: string
  session_id: string
  request_id: string | null
}

export async function enqueueActiveScan(payload: ActiveScanPayload): Promise<ScanQueueJob> {
  const { data } = await apiClient.post<ScanQueueJob>('/api/active-scanner/queue', payload)
  return data
}

export async function fetchScanJob(jobId: string): Promise<ScanQueueJob> {
  const { data } = await apiClient.get<ScanQueueJob>(`/api/active-scanner/queue/${jobId}`)
  return data
}

export async function fetchActiveScanJob(sessionId?: string): Promise<ScanQueueJob | null> {
  const { data } = await apiClient.get<ScanQueueJob | null>('/api/active-scanner/queue/active', {
    params: sessionId ? { session_id: sessionId } : undefined,
  })
  return data
}

export async function cancelScanJob(jobId: string): Promise<ScanQueueJob> {
  const { data } = await apiClient.post<ScanQueueJob>(`/api/active-scanner/queue/${jobId}/cancel`)
  return data
}
