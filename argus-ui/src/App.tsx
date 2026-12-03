import { useCallback, useEffect, useState } from 'react'
import { Activity, FileCode2, Lock, Network, Pause, Play, ShieldAlert } from 'lucide-react'
import { collectorClient } from './api/collectorClient'
import { AlertsView } from './components/AlertsView'
import { EndpointDrawer } from './components/EndpointDrawer'
import { OpenApiView } from './components/OpenApiView'
import { TopologyGraph } from './components/TopologyGraph'
import { MOCK_ALERTS, MOCK_OPENAPI, MOCK_TOPOLOGY } from './data/mockTelemetry'
import type { EndpointNodeData, SecurityAlert, TopologyResponse } from './types/argus'

type ActiveTab = 'topology' | 'alerts' | 'openapi'

export function App() {
  const [tab, setTab] = useState<ActiveTab>('topology')
  const [isLiveMode, setIsLiveMode] = useState(true)
  const [paused, setPaused] = useState(false)
  const [collectorOffline, setCollectorOffline] = useState(false)
  const [topology, setTopology] = useState<TopologyResponse>(MOCK_TOPOLOGY)
  const [alerts, setAlerts] = useState<SecurityAlert[]>(MOCK_ALERTS)
  const [openapi, setOpenapi] = useState<Record<string, unknown>>(MOCK_OPENAPI)
  const [selectedEndpoint, setSelectedEndpoint] = useState<EndpointNodeData | null>(null)

  const refreshLive = useCallback(async () => {
    try {
      const [topoData, alertData, specData] = await Promise.all([
        collectorClient.fetchTopology(),
        collectorClient.fetchAlerts(),
        collectorClient.fetchOpenApi(),
      ])
      setTopology(topoData)
      setAlerts(alertData)
      setOpenapi(specData)
      setCollectorOffline(false)
    } catch {
      setCollectorOffline(true)
    }
  }, [])

  useEffect(() => {
    if (!isLiveMode) {
      setTopology(MOCK_TOPOLOGY)
      setAlerts(MOCK_ALERTS)
      setOpenapi(MOCK_OPENAPI)
      setCollectorOffline(false)
      return
    }
    void refreshLive()
    if (paused) return
    const timer = setInterval(() => void refreshLive(), 2000)
    return () => clearInterval(timer)
  }, [isLiveMode, paused, refreshLive])

  const handleJumpToEndpoint = (endpointName: string) => {
    const match = topology.endpoints.find((ep) => ep.endpoint === endpointName)
    setTab('topology')
    if (match) setSelectedEndpoint(match)
  }

  return (
    <div className="min-h-screen bg-[#0B0F17] text-slate-100">
      <header className="border-b border-slate-800/80 bg-[#0d131f]/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-sky-500/20 text-sky-400 ring-1 ring-sky-500/40">
              <Network className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white">Argus</h1>
                <span className="flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                  <Lock className="h-3 w-3" />
                  100% Local-First ({collectorClient.baseUrl})
                </span>
              </div>
              <p className="text-xs text-slate-400">
                In-Process Runtime Security & Living Contract Sentinel
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {isLiveMode && (
              <button
                onClick={() => setPaused((p) => !p)}
                className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
                {paused ? 'Resume' : 'Pause'}
              </button>
            )}
            <button
              onClick={() => setIsLiveMode((v) => !v)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                isLiveMode
                  ? 'bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40'
                  : 'bg-purple-500/20 text-purple-300 ring-1 ring-purple-500/40'
              }`}
            >
              {isLiveMode ? 'Live Collector' : 'Demo Mode'}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 px-6 py-6">
        {isLiveMode && collectorOffline && (
          <div className="rounded-xl border border-amber-500/40 bg-amber-950/30 px-4 py-3 text-xs text-amber-200">
            Collector not reachable at <code className="font-mono">{collectorClient.baseUrl}</code>.
            Start it locally or switch to <strong>Demo Mode</strong> in the top right to preview sample telemetry.
          </div>
        )}

        <section className="grid grid-cols-2 gap-4 md:grid-cols-4">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-4">
            <div className="text-xs text-slate-400">Active Endpoints</div>
            <div className="mt-1 text-2xl font-bold text-white">
              {topology.kpis.active_endpoints}
            </div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-4">
            <div className="text-xs text-slate-400">Shadow Endpoints</div>
            <div className="mt-1 text-2xl font-bold text-amber-400">
              {topology.kpis.shadow_endpoints}
            </div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-4">
            <div className="text-xs text-slate-400">Unmasked Leaks</div>
            <div className="mt-1 text-2xl font-bold text-red-400">
              {topology.kpis.active_leaks}
            </div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-4">
            <div className="text-xs text-slate-400">p99 Overhead / Dropped</div>
            <div className="mt-1 text-2xl font-bold text-emerald-400">
              {topology.kpis.p99_ms}ms{' '}
              <span className="text-sm font-normal text-slate-400">
                / {topology.kpis.dropped_events_total}
              </span>
            </div>
          </div>
        </section>

        <nav className="flex items-center gap-2 border-b border-slate-800 pb-3">
          <button
            onClick={() => setTab('topology')}
            className={`flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
              tab === 'topology'
                ? 'bg-sky-500/20 text-sky-300 ring-1 ring-sky-500/40'
                : 'text-slate-400 hover:bg-slate-800'
            }`}
          >
            <Activity className="h-4 w-4" />
            Topology Graph
          </button>
          <button
            onClick={() => setTab('alerts')}
            className={`flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
              tab === 'alerts'
                ? 'bg-red-500/20 text-red-300 ring-1 ring-red-500/40'
                : 'text-slate-400 hover:bg-slate-800'
            }`}
          >
            <ShieldAlert className="h-4 w-4" />
            Leak & Drift Alerts ({alerts.length})
          </button>
          <button
            onClick={() => setTab('openapi')}
            className={`flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
              tab === 'openapi'
                ? 'bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40'
                : 'text-slate-400 hover:bg-slate-800'
            }`}
          >
            <FileCode2 className="h-4 w-4" />
            Living OpenAPI 3.1
          </button>
        </nav>

        {tab === 'topology' && (
          <TopologyGraph topology={topology} onSelectEndpoint={setSelectedEndpoint} />
        )}
        {tab === 'alerts' && (
          <AlertsView alerts={alerts} onJumpToEndpoint={handleJumpToEndpoint} />
        )}
        {tab === 'openapi' && (
          <OpenApiView
            spec={openapi}
            isLiveMode={isLiveMode}
            onUploadContract={async (contract) => {
              await collectorClient.uploadContract(contract)
              await refreshLive()
            }}
          />
        )}
      </main>

      <EndpointDrawer
        endpoint={selectedEndpoint}
        alerts={alerts}
        onClose={() => setSelectedEndpoint(null)}
      />
    </div>
  )
}

export default App
