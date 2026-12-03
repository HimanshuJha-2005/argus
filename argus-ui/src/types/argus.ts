export type FindingCategory = 'SECRET_LEAK' | 'PII_LEAK'
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'

export interface SecurityAlert {
  id: string
  timestamp_epoch_ms: number
  service: string
  endpoint: string
  category: FindingCategory
  severity: Severity
  description: string
  matched_sample: string
}

export interface EndpointNodeData {
  id: string
  service: string
  runtime: string
  http_method: string
  route_template: string
  endpoint: string
  request_count: number
  p50_ms: number
  p99_ms: number
  status_codes: number[]
  principals: string[]
  roles: string[]
  tool_callers: string[]
  sample_paths: string[]
  request_schema: Record<string, unknown>
  response_schema: Record<string, unknown>
  leak_count: number
  is_shadow: boolean
  has_drift: boolean
}

export interface TopologyKpis {
  active_endpoints: number
  shadow_endpoints: number
  active_leaks: number
  dropped_events_total: number
  p99_ms: number
}

export interface TopologyResponse {
  kpis: TopologyKpis
  services: { id: string; request_count: number }[]
  tool_callers: string[]
  endpoints: EndpointNodeData[]
}
