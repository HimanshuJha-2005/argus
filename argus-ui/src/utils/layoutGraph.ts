import type { Edge, Node } from '@xyflow/react'
import type { EndpointNodeData, TopologyResponse } from '../types/argus'

export function buildTopologyGraph(
  topology: TopologyResponse,
  filter: 'all' | 'leaks' | 'shadow',
): { nodes: Node[]; edges: Edge[] } {
  const nodes: Node[] = []
  const edges: Edge[] = []

  const filteredEndpoints = topology.endpoints.filter((ep) => {
    if (filter === 'leaks') return ep.leak_count > 0
    if (filter === 'shadow') return ep.is_shadow
    return true
  })

  // Column 1: Tool Callers
  topology.tool_callers.forEach((caller, idx) => {
    nodes.push({
      id: `caller:${caller}`,
      type: 'toolCaller',
      position: { x: 40, y: 80 + idx * 120 },
      data: { label: caller },
    })
  })

  // Column 2: Services
  topology.services.forEach((svc, idx) => {
    nodes.push({
      id: `svc:${svc.id}`,
      type: 'service',
      position: { x: 340, y: 100 + idx * 160 },
      data: { label: svc.id, requestCount: svc.request_count },
    })
  })

  // Column 3: Endpoints
  filteredEndpoints.forEach((ep: EndpointNodeData, idx) => {
    const epNodeId = `ep:${ep.id}`
    nodes.push({
      id: epNodeId,
      type: 'endpoint',
      position: { x: 680, y: 30 + idx * 125 },
      data: { endpoint: ep },
    })

    const hasLeak = ep.leak_count > 0
    edges.push({
      id: `edge:svc->${ep.id}`,
      source: `svc:${ep.service}`,
      target: epNodeId,
      animated: true,
      style: {
        stroke: hasLeak ? '#ef4444' : ep.is_shadow ? '#f59e0b' : '#10b981',
        strokeWidth: hasLeak ? 2.5 : 1.75,
      },
    })

    ep.tool_callers.forEach((caller) => {
      const edgeId = `edge:${caller}->${ep.service}`
      if (!edges.some((e) => e.id === edgeId)) {
        edges.push({
          id: edgeId,
          source: `caller:${caller}`,
          target: `svc:${ep.service}`,
          animated: true,
          style: { stroke: '#a855f7', strokeWidth: 2 },
        })
      }
    })
  })

  return { nodes, edges }
}
