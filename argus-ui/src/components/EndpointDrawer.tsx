import { useEffect } from 'react'
import { ShieldAlert, X } from 'lucide-react'
import type { EndpointNodeData, SecurityAlert } from '../types/argus'

interface EndpointDrawerProps {
  endpoint: EndpointNodeData | null
  alerts: SecurityAlert[]
  onClose: () => void
}

export function EndpointDrawer({ endpoint, alerts, onClose }: EndpointDrawerProps) {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [onClose])

  if (!endpoint) return null

  const matchingAlerts = alerts.filter((a) => a.endpoint === endpoint.endpoint)

  return (
    <div className="fixed inset-y-0 right-0 z-50 flex w-full max-w-lg flex-col border-l border-slate-800 bg-[#0d131f] shadow-2xl">
      <div className="flex items-start justify-between border-b border-slate-800 p-5">
        <div>
          <div className="flex items-center gap-2">
            <span className="rounded bg-sky-500/20 px-2 py-0.5 font-mono text-xs font-bold text-sky-300">
              {endpoint.http_method}
            </span>
            <span className="text-xs text-slate-400">{endpoint.service}</span>
          </div>
          <h2 className="mt-1.5 font-mono text-base font-semibold text-white">
            {endpoint.route_template}
          </h2>
        </div>
        <button
          onClick={onClose}
          className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          aria-label="Close drawer"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <div className="flex-1 space-y-5 overflow-y-auto p-5 text-sm">
        <div className="grid grid-cols-3 gap-3">
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
            <div className="text-[11px] text-slate-400">Requests</div>
            <div className="mt-0.5 text-lg font-bold text-white">{endpoint.request_count}</div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
            <div className="text-[11px] text-slate-400">p50 / p99</div>
            <div className="mt-0.5 text-lg font-bold text-emerald-400">
              {endpoint.p50_ms} / {endpoint.p99_ms}ms
            </div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
            <div className="text-[11px] text-slate-400">Status Codes</div>
            <div className="mt-0.5 font-mono text-sm font-bold text-slate-200">
              {endpoint.status_codes.join(', ') || '—'}
            </div>
          </div>
        </div>

        {matchingAlerts.length > 0 && (
          <div>
            <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-red-400">
              <ShieldAlert className="h-4 w-4" />
              Active Leaks ({matchingAlerts.length})
            </h3>
            <div className="space-y-2">
              {matchingAlerts.map((alert) => (
                <div
                  key={alert.id}
                  className="rounded-xl border border-red-500/30 bg-red-950/20 p-3 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-red-300">{alert.description}</span>
                    <span className="rounded bg-red-500/20 px-1.5 py-0.5 text-[10px] font-bold text-red-300">
                      {alert.severity}
                    </span>
                  </div>
                  <div className="mt-1 font-mono text-slate-300">
                    Masked sample: {alert.matched_sample}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        <div>
          <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Observed Literal Paths
          </h3>
          <div className="space-y-1 rounded-xl border border-slate-800 bg-slate-900/60 p-3 font-mono text-xs text-slate-300">
            {endpoint.sample_paths.length > 0
              ? endpoint.sample_paths.map((p) => <div key={p}>{p}</div>)
              : 'No literal paths recorded'}
          </div>
        </div>

        <div>
          <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Security Context (Principals & Roles)
          </h3>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3 text-xs text-slate-300">
            <div>Principals: {endpoint.principals.join(', ') || 'Unauthenticated / anonymous'}</div>
            <div className="mt-1">Roles: {endpoint.roles.join(', ') || 'None'}</div>
          </div>
        </div>

        <div>
          <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Inferred Response Payload Schema
          </h3>
          <pre className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-emerald-300">
            {JSON.stringify(endpoint.response_schema, null, 2)}
          </pre>
        </div>

        {Object.keys(endpoint.request_schema).length > 0 && (
          <div>
            <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Inferred Request Payload Schema
            </h3>
            <pre className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-sky-300">
              {JSON.stringify(endpoint.request_schema, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  )
}
