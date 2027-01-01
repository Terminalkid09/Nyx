import { apiClient } from '../client'

export interface SensorEnrollmentRequest {
  name: string
  scope_cidrs: string[]
  ports: number[]
}

export interface SensorEnrollment {
  code: string
  name: string
  scope_cidrs: string[]
  ports: number[]
  expires_at: string
}

export interface SensorSummary {
  sensor_id: string
  name: string
  scope_cidrs: string[]
  ports: number[]
  created_at: string
  agent_version: string
  online: boolean
  last_seen: string | null
  packets_received: number
  packets_accepted: number
  packets_dropped_out_of_scope: number
  packets_dropped_invalid: number
  bytes_received: number
  batches: number
  packets_buffered: number
  frames_buffered: number
  quic_connections: number
}

export interface SensorPacket {
  timestamp: string
  length?: number
  proto?: string
  service?: string
  src?: string
  dst?: string
  sport?: number
  dport?: number
  [key: string]: unknown
}

export interface SensorFrame {
  frame_type: string
  timestamp: string
  data: Record<string, unknown>
  five_tuple?: Record<string, unknown> | null
}

export interface SensorQuicConnection {
  conn_id: string
  version?: number | null
  version_name?: string | null
  sni?: string | null
  alpn?: string[]
  http3?: boolean
  packet_count?: number
  initial_decrypted?: boolean
  last_seen?: string | null
  [key: string]: unknown
}

export interface SensorSmbConnection {
  conn_id: string
  version?: string
  dialect?: string
  username?: string | null
  domain?: string | null
  shares?: string[]
  message_count?: number
  bytes?: number
  commands?: Record<string, number>
  last_seen?: string | null
  [key: string]: unknown
}

export async function listSensors(): Promise<SensorSummary[]> {
  const { data } = await apiClient.get<SensorSummary[]>('/api/sensors')
  return data
}

export async function createSensorEnrollment(
  body: SensorEnrollmentRequest,
): Promise<SensorEnrollment> {
  const { data } = await apiClient.post<SensorEnrollment>('/api/sensors/enrollments', body)
  return data
}

export async function revokeSensor(sensorId: string): Promise<{ status: string; sensor_id: string }> {
  const { data } = await apiClient.delete<{ status: string; sensor_id: string }>(
    `/api/sensors/${encodeURIComponent(sensorId)}`,
  )
  return data
}

export async function fetchSensorPackets(sensorId: string, limit = 200): Promise<SensorPacket[]> {
  const { data } = await apiClient.get<SensorPacket[]>(
    `/api/sensors/${encodeURIComponent(sensorId)}/packets`,
    { params: { limit } },
  )
  return data
}

export async function fetchSensorFrames(sensorId: string, limit = 200): Promise<SensorFrame[]> {
  const { data } = await apiClient.get<SensorFrame[]>(
    `/api/sensors/${encodeURIComponent(sensorId)}/frames`,
    { params: { limit } },
  )
  return data
}

export async function fetchSensorQuic(sensorId: string): Promise<SensorQuicConnection[]> {
  const { data } = await apiClient.get<SensorQuicConnection[]>(
    `/api/sensors/${encodeURIComponent(sensorId)}/quic`,
  )
  return data
}

export async function fetchSensorSmb(sensorId: string): Promise<SensorSmbConnection[]> {
  const { data } = await apiClient.get<SensorSmbConnection[]>(
    `/api/sensors/${encodeURIComponent(sensorId)}/smb`,
  )
  return data
}
