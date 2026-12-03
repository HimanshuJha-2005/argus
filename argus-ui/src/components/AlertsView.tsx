import { useState } from 'react'
import { ArrowUpRight, ShieldAlert } from 'lucide-react'
import type { SecurityAlert, Severity } from '../types/argus'

interface AlertsViewProps {
  alerts: SecurityAlert[]
  onJumpToEndpoint: (endpointName: string) => void
}

const SEVERITY_BADGE: Record<Severity, string> = {
  CRITICAL: 'bg-red-500/20 text-red-300 ring-1 ring-red-500/40',
  HIGH: 'bg-orange-500/20 text-orange-300 ring-1 ring-orange-500/40',
  MEDIUM: 'bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/40',
  LOW: 'bg-slate-700/60 text-slate-300',
}

export function AlertsView({ alerts, onJumpToEndpoint }: AlertsViewProps) {
  const [severityFilter, setSeverityFilter] = useState<'ALL' | Severity>('ALL')

  const visible = alerts.filter((a) =>
    severityFilter === 'ALL' ? true : a.severity === severityFilter,
  )

  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-950/70">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <ShieldAlert className="h-4 w-4 text-red-400" />
          Live Secret & PII Leak Alerts ({visible.length})
        </div>
        <div className="flex items-center gap-1.5">
          {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => (
            <button
              key={sev}
              onClick={() => setSeverityFilter(sev)}
              className={`rounded-lg px-2.5 py-1 text-xs font-medium ${
                severityFilter === sev
                  ? 'bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/40'
                  : 'text-slate-400 hover:bg-slate-800'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {visible.length === 0 ? (
        <div className="p-10 text-center text-sm text-slate-400">
          No leaks detected for this filter. All observed payloads are clean.
        </div>
      ) : (
        <div className="divide-y divide-slate-800/80">
          {visible.map((alert) => (
            <div
              key={alert.id}
              className="flex flex-wrap items-center justify-between gap-4 px-4 py-3.5 hover:bg-slate-900/40"
            >
              <div>
                <div className="flex items-center gap-2">
                  <span
                    className={`rounded px-2 py-0.5 text-[10px] font-bold ${SEVERITY_BADGE[alert.severity]}`}
                  >
                    {alert.severity}
                  </span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-300">
                    {alert.category}
                  </span>
                  <span className="text-sm font-medium text-white">{alert.description}</span>
                </div>
                <div className="mt-1.5 flex flex-wrap items-center gap-3 font-mono text-xs text-slate-400">
                  <span>{alert.endpoint}</span>
                  <span>•</span>
                  <span className="text-red-300">Masked: {alert.matched_sample}</span>
                </div>
              </div>

              <button
                onClick={() => onJumpToEndpoint(alert.endpoint)}
                className="flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                Inspect Node
                <ArrowUpRight className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
