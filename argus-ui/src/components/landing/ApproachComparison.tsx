import { useState } from 'react'

type Approach = 'argus' | 'swagger' | 'ebpf'

const DETAILS: Record<
  Approach,
  {
    name: string
    routeOutput: string
    untypedOutput: string
    errorOutput: string
    privacyNote: string
    verdict: string
  }
> = {
  argus: {
    name: 'Argus In-Process Sensor',
    routeOutput: 'GET /api/v1/orders/{order_id}  (Read from framework HandlerMapping)',
    untypedOutput: 'Full object inferred: { orderId: string, price: number, item: string }',
    errorOutput: 'Captures live 404 & 500 @ControllerAdvice JSON bodies automatically',
    privacyNote: 'Payloads inspected locally; secrets masked before leaving loopback',
    verdict: 'Complete runtime truth on any laptop or CI runner',
  },
  swagger: {
    name: 'Static Annotations (Swagger / springdoc)',
    routeOutput: 'GET /api/v1/orders/{orderId}  (From static @GetMapping annotation)',
    untypedOutput: 'ResponseEntity<?> or Map<String, Object> emits empty { type: "object" }',
    errorOutput: 'Misses undeclared runtime 4xx/5xx exception handler JSON shapes',
    privacyNote: 'Never inspects runtime values, so leaked API keys pass unnoticed',
    verdict: 'Blind to dynamic payloads, leaked secrets, and live drift',
  },
  ebpf: {
    name: 'External Network / eBPF Sidecar',
    routeOutput: 'GET /api/v1/orders/ord_998124  (Guesses parameters with regex heuristics)',
    untypedOutput: 'Sees network bytes only after TLS termination hacks or proxy MITM',
    errorOutput: 'Lacks Spring SecurityContext principal IDs and app-layer context',
    privacyNote: 'Typically ships mirrored production traffic to external SaaS clouds',
    verdict: 'Requires root kernel probes, Kubernetes infra, or off-host mirroring',
  },
}

export function ApproachComparison() {
  const [selected, setSelected] = useState<Approach>('argus')
  const current = DETAILS[selected]

  return (
    <section id="comparison" className="border-t border-zinc-200 bg-[#fafaf9] py-28">
      <div className="mx-auto max-w-6xl px-6">
        <div className="grid grid-cols-1 gap-12 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <h2 className="font-display text-3xl font-bold leading-tight tracking-[-0.03em] text-zinc-950 sm:text-4xl">
              Static code annotations guess. External proxies sit outside.
            </h2>
            <p className="mt-4 text-sm leading-relaxed text-zinc-600">
              Toggle between approaches to see what each actually extracts on a real Spring Boot or
              FastAPI service.
            </p>

            <div className="mt-8 flex flex-col gap-2">
              {(['argus', 'swagger', 'ebpf'] as Approach[]).map((key) => {
                const active = key === selected
                return (
                  <button
                    key={key}
                    onClick={() => setSelected(key)}
                    className={`rounded-lg border px-4 py-3 text-left text-xs font-medium transition ${
                      active
                        ? 'border-zinc-950 bg-zinc-950 text-white'
                        : 'border-zinc-200 bg-white text-zinc-700 hover:border-zinc-300'
                    }`}
                  >
                    {DETAILS[key].name}
                  </button>
                )
              })}
            </div>
          </div>

          <div className="lg:col-span-7">
            <div className="overflow-hidden rounded-2xl border border-zinc-300 bg-white">
              <div className="border-b border-zinc-200 bg-zinc-50 px-6 py-4">
                <div className="font-display text-base font-semibold text-zinc-950">
                  {current.name}
                </div>
                <div className="mt-1 text-xs text-zinc-500">{current.verdict}</div>
              </div>

              <dl className="divide-y divide-zinc-200 text-xs">
                <div className="px-6 py-4">
                  <dt className="font-medium text-zinc-500">Route Template Resolution</dt>
                  <dd className="mt-1.5 font-mono text-zinc-900">{current.routeOutput}</dd>
                </div>
                <div className="px-6 py-4">
                  <dt className="font-medium text-zinc-500">Dynamic & Untyped Payloads</dt>
                  <dd className="mt-1.5 text-sm text-zinc-800">{current.untypedOutput}</dd>
                </div>
                <div className="px-6 py-4">
                  <dt className="font-medium text-zinc-500">Error Envelopes & Secrets</dt>
                  <dd className="mt-1.5 text-sm text-zinc-800">{current.errorOutput}</dd>
                </div>
                <div className="px-6 py-4">
                  <dt className="font-medium text-zinc-500">Data Privacy Boundary</dt>
                  <dd className="mt-1.5 text-sm text-zinc-800">{current.privacyNote}</dd>
                </div>
              </dl>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
