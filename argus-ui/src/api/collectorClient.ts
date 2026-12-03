import type { SecurityAlert, TopologyResponse } from '../types/argus'

const DEFAULT_BASE_URL =
  import.meta.env.VITE_ARGUS_COLLECTOR_URL ?? 'http://127.0.0.1:4319'

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(`${DEFAULT_BASE_URL}${path}`)
  if (!res.ok) {
    throw new Error(`Collector HTTP ${res.status}`)
  }
  return (await res.json()) as T
}

export const collectorClient = {
  baseUrl: DEFAULT_BASE_URL,

  fetchTopology(): Promise<TopologyResponse> {
    return getJson<TopologyResponse>('/v1/topology')
  },

  async fetchAlerts(): Promise<SecurityAlert[]> {
    const data = await getJson<{ alerts: SecurityAlert[] }>('/v1/alerts')
    return data.alerts
  },

  fetchOpenApi(): Promise<Record<string, unknown>> {
    return getJson<Record<string, unknown>>('/v1/openapi.json')
  },

  async uploadContract(contract: Record<string, unknown>): Promise<void> {
    const res = await fetch(`${DEFAULT_BASE_URL}/v1/contract`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(contract),
    })
    if (!res.ok) {
      throw new Error(`Failed to upload contract: HTTP ${res.status}`)
    }
  },
}
