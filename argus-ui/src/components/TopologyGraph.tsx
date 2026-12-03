import { useMemo, useState } from 'react'
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type NodeProps,
} from '@xyflow/react'
import { Bot, Server, ShieldAlert } from 'lucide-react'
import type { EndpointNodeData, TopologyResponse } from '../types/argus'
import { buildTopologyGraph } from '../utils/layoutGraph'

function ToolCallerNode({ data }: NodeProps) {
  return (
    <div className="rounded-xl border border-purple-500/40 bg-slate-900/95 px-4 py-3 shadow-lg shadow-purple-950/30">
      <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-purple-300">
        <Bot className="h-4 w-4" />
        Tool Caller
      </div>
      <div className="mt-1 text-sm font-semibold text-white">{String(data.label)}</div>
      <Handle type="source" position={Position.Right} className="!bg-purple-400" />
    </div>
  )
}

function ServiceNode({ data }: NodeProps) {
  return (
    <div className="rounded-xl border border-sky-500/40 bg-slate-900/95 px-4 py-3 shadow-lg shadow-sky-950/30">
      <Handle type="target" position={Position.Left} className="!bg-sky-400" />
      <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-sky-300">
        <Server className="h-4 w-4" />
        Runtime Sensor
      </div>
      <div className="mt-1 text-sm font-semibold text-white">{String(data.label)}</div>
      <div className="mt-0.5 text-xs text-slate-400">{String(data.requestCount)} requests</div>
      <Handle type="source" position={Position.Right} className="!bg-sky-400" />
    </div>
  )
}

function EndpointNode({ data }: NodeProps) {
  const ep = data.endpoint as EndpointNodeData
  const hasLeak = ep.leak_count > 0
  const borderClass = hasLeak
    ? 'border-red-500 shadow-red-950/50 ring-2 ring-red-500/30'
    : ep.is_shadow
      ? 'border-amber-500 shadow-amber-950/40'
      : 'border-emerald-500/50 shadow-emerald-950/30'

  return (
    <div
      className={`min-w-[270px] cursor-pointer rounded-xl border bg-slate-900/95 px-4 py-3 shadow-lg transition hover:brightness-110 ${borderClass}`}
    >
      <Handle type="target" position={Position.Left} className="!bg-slate-400" />
      <div className="flex items-center justify-between gap-2">
        <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs font-bold text-sky-300">
          {ep.http_method}
        </span>
        <div className="flex items-center gap-1.5">
          {ep.is_shadow && (
            <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
              SHADOW
            </span>
          )}
          {hasLeak && (
            <span className="flex items-center gap-1 rounded bg-red-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-red-300">
              <ShieldAlert className="h-3 w-3" />
              {ep.leak_count} LEAK
            </span>
          )}
        </div>
      </div>
      <div className="mt-1.5 font-mono text-xs font-medium text-slate-100">{ep.route_template}</div>
      <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
        <span>{ep.request_count} reqs</span>
        <span>p99 {ep.p99_ms}ms</span>
      </div>
    </div>
  )
}

const nodeTypes = {
  toolCaller: ToolCallerNode,
  service: ServiceNode,
  endpoint: EndpointNode,
}

interface TopologyGraphProps {
  topology: TopologyResponse
  onSelectEndpoint: (ep: EndpointNodeData) => void
}

export function TopologyGraph({ topology, onSelectEndpoint }: TopologyGraphProps) {
  const [filter, setFilter] = useState<'all' | 'leaks' | 'shadow'>('all')
  const { nodes, edges } = useMemo(
    () => buildTopologyGraph(topology, filter),
    [topology, filter],
  )

  return (
    <div className="flex h-[560px] flex-col rounded-2xl border border-slate-800 bg-slate-950/70">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-2.5">
        <div className="text-xs text-slate-400">
          Click any <span className="font-semibold text-slate-200">Endpoint</span> node to inspect inferred Payload Schema, Principals, and Leaks.
        </div>
        <div className="flex items-center gap-1.5">
          {(
            [
              ['all', 'All Endpoints'],
              ['leaks', 'Leaks Only'],
              ['shadow', 'Shadow Endpoints'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              onClick={() => setFilter(key)}
              className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                filter === key
                  ? 'bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/40'
                  : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="flex-1">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          fitView
          onNodeClick={(_, node) => {
            if (node.type === 'endpoint' && node.data?.endpoint) {
              onSelectEndpoint(node.data.endpoint as EndpointNodeData)
            }
          }}
        >
          <Background color="#1e293b" gap={20} />
          <Controls />
          <MiniMap
            nodeColor={(n) => {
              if (n.type === 'endpoint') {
                const ep = n.data?.endpoint as EndpointNodeData | undefined
                if (ep && ep.leak_count > 0) return '#ef4444'
                if (ep?.is_shadow) return '#f59e0b'
                return '#10b981'
              }
              return '#38bdf8'
            }}
            maskColor="rgba(11, 15, 23, 0.8)"
            style={{ backgroundColor: '#0f172a' }}
          />
        </ReactFlow>
      </div>
    </div>
  )
}
