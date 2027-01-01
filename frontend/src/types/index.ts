export interface NyxRequest {
  id: string
  session_id: string
  timestamp: string
  method: string
  url: string
  host: string
  path: string
  query?: string | null
  scheme?: string | null
  port?: number | null
  source?: string
  parent_id?: string | null
  http_version: string
  response_http_version?: string | null
  request_headers: Record<string, string>
  request_body: string | null
  raw_request?: string | null
  response_status: number | null
  response_reason: string | null
  response_headers: Record<string, string> | null
  response_body: string | null
  response_content_type: string | null
  response_size_bytes: number | null
  response_time_ms: number | null
  raw_response?: string | null
  redirect_chain?: { url: string; status: number | null; location: string | null }[] | null
  set_cookie?: string[] | null
  timing?: Record<string, unknown> | null
  proxy_used?: string | null
  tls_alpn?: string | null
  is_flagged: boolean
  tags: string[]
  api_type: 'rest' | 'graphql' | 'grpc' | null
  tls_version: string | null
  notes: string | null
}

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'

export interface NyxFinding {
  id: string
  session_id: string
  request_id: string | null
  created_at: string
  module: string
  severity: Severity
  title: string
  description: string
  evidence: string | null
  remediation: string | null
  cwe: string | null
  cvss_score: number | null
  cvss_vector?: string | null
  is_false_positive?: boolean
  retest_status?: string | null
  retested_at?: string | null
  url?: string
  param?: string
  location?: string | null
  payload?: string | null
  confidence?: string | null
  evidence_request_id?: string | null
  details?: Record<string, unknown> | null
}

export interface EvidenceRequestSnapshot {
  method: string
  url: string
  http_version: string | null
  headers: Record<string, string>
  body: string | null
  body_truncated: boolean
}

export interface EvidenceResponseSnapshot {
  status: number | null
  reason: string | null
  headers: Record<string, string>
  body: string | null
  body_truncated: boolean
  content_type: string | null
  size_bytes: number | null
  time_ms: number | null
}

export interface FindingEvidence {
  finding_id: string
  request_id: string | null
  evidence: string | null
  request: EvidenceRequestSnapshot | null
  response: EvidenceResponseSnapshot | null
  curl: string | null
  repeater: { method: string; url: string; headers: Record<string, string>; body: string | null } | null
}

export interface AuthzABResult {
  url: string
  method: string
  a: { status: number; length: number; content_type: string | null }
  b: { status: number; length: number; content_type: string | null }
  similarity: number
  suspected: boolean
  reason: string
  diff: string
  finding_recorded: boolean
}

export interface NyxSession {
  id: string
  name: string
  created_at: string
  updated_at: string
  scope: string[]
  notes: string | null
  is_active: boolean
}

export interface InterceptorRule {
  id: string
  session_id: string
  enabled: boolean
  name: string
  scope: 'request' | 'response' | 'both'
  intercept_on_match: boolean
  match_type: string | null
  match_pattern: string | null
  is_regex: boolean
  order: number
}

export interface InterceptedItem {
  id: string
  request_id?: string
  created_at: string
  kind?: 'http' | 'websocket'
  direction: string
  is_binary?: boolean
  body_encoding?: 'text' | 'hex'
  payload?: string | null
  payload_size?: number
  ws_message_index?: number
  status: string
  method: string | null
  url: string | null
  headers: Record<string, string> | null
  body: string | null
  host: string | null
  path: string | null
  http_version: string | null
  status_code: number | null
  response_headers: Record<string, string> | null
  response_body: string | null
  modified_method: string | null
  modified_url: string | null
  modified_status: number | null
  modified_headers: Record<string, string> | null
  modified_body: string | null
  action: string | null
}

export interface SessionHandlingRule {
  id: string
  session_id: string
  name: string
  rule_type: 'cookie_jar' | 'macro' | 'session_check'
  enabled: boolean
  config: Record<string, unknown>
  order: number
}

export interface CookieEntry {
  id: string
  session_id: string
  domain: string
  name: string
  value: string
  path: string
  secure: boolean
  http_only: boolean
  same_site: string | null
  expires: string | null
  created_at: string
}

export interface ComparerItem {
  id: string
  session_id: string
  left_request_id: string | null
  right_request_id: string | null
  left_type: string
  right_type: string
  left_content: string | null
  right_content: string | null
  left_label: string | null
  right_label: string | null
  created_at: string
  notes: string | null
}

export interface DiffResult {
  added: string[]
  removed: string[]
  unchanged: string[]
  sections: { type: string; lines: string[] }[]
}

export interface Project {
  id: string
  name: string
  description: string | null
  session_id: string | null
  created_at: string
  updated_at: string
  project_data: Record<string, unknown>
}

export interface ScanJob {
  id: string
  session_id: string
  scan_type: string
  target_url: string | null
  config: Record<string, unknown>
  status: 'pending' | 'running' | 'completed' | 'failed' | 'cancelled'
  progress: number
  total_tasks: number
  completed_tasks: number
  created_at: string
  started_at: string | null
  completed_at: string | null
}

export interface WebSocketMsg {
  id: string
  session_id: string
  request_id: string
  direction: string
  timestamp: string
  payload: string | null
  is_binary: boolean
  payload_size: number
}

export interface AuthJwtResult {
  header: Record<string, unknown>
  payload: Record<string, unknown>
  signature: string
  issues: { type: string; severity: string; description: string }[]
}

export interface SearchResult {
  type: string
  id: string
  snippet: string
  match_location: string
  url: string | null
}

export interface FuzzJobExtended extends FuzzJob {
  attack_type: string
  positions: { name: string; value: string; wordlist_index: number }[]
  grep_matches: { name: string; pattern: string; is_regex: boolean }[]
  extractors: { name: string; pattern: string; is_regex: boolean; group: number }[]
  request_template: string
}

export interface FuzzJob {
  id: string
  session_id: string
  status: 'pending' | 'running' | 'done' | 'cancelled'
  total_requests: number
  completed_requests: number
  wordlist_name: string
  rate_limit_rps: number
}

export interface CollaboratorInteraction {
  id: string
  token: string
  interaction_type: 'dns' | 'http' | 'https'
  source_ip: string
  received_at: string
  raw_payload: string | null
}

export type WsEvent =
  | ({ type: 'request.captured' } & NyxRequest)
  | { type: 'response.received'; request_id: string; status: number; headers: Record<string, string>; body: string | null; size_bytes: number; response_time_ms: number }
  | ({ type: 'finding.created' } & NyxFinding)
  | { type: 'fuzz.progress'; job_id: string; completed: number; total: number; last_payload: string }
  | { type: 'collaborator.hit'; token: string; interaction_type: string; source_ip: string }
  | { type: 'interceptor.request.paused'; item_id: string; request_id: string; method: string; url: string; headers: Record<string, string>; body: string | null }
  | { type: 'interceptor.response.paused'; item_id: string; request_id: string; status: number; headers: Record<string, string>; body: string | null }
  | { type: 'automation.url_discovered'; url: string; source: string }
  | { type: 'automation.scan_started'; url: string; checks_count: number }
