import { useState } from 'react'
import { Activity, FileCode2, GitCompare, ShieldAlert } from 'lucide-react'

type ShowcaseTab = 'secrets' | 'openapi' | 'drift' | 'buffer'

const TABS: { id: ShowcaseTab; label: string; icon: typeof ShieldAlert }[] = [
  { id: 'secrets', label: 'Secret & PII Scanner', icon: ShieldAlert },
  { id: 'openapi', label: 'OpenAPI 3.1 Synthesizer', icon: FileCode2 },
  { id: 'drift', label: 'Shadow & Contract Drift', icon: GitCompare },
  { id: 'buffer', label: 'Ring Buffer Pressure', icon: Activity },
]

export function InteractiveShowcase() {
  const [activeTab, setActiveTab] = useState<ShowcaseTab>('secrets')
  const [burstLoad, setBurstLoad] = useState(4200)

  const capacity = 16384
  const dropped = burstLoad > capacity ? burstLoad - capacity : 0
  const retained = Math.min(burstLoad, capacity)

  return (
    <section id="platform" className="border-t border-zinc-200 bg-white py-28">
      <div className="mx-auto max-w-6xl px-6">
        <div className="max-w-2xl">
          <h2 className="font-display text-3xl font-bold tracking-[-0.03em] text-zinc-950 sm:text-5xl">
            Four runtime engines in one in-process footprint.
          </h2>
          <p className="mt-4 text-base leading-relaxed text-zinc-600">
            Inspect every subsystem running inside the Argus sensor and local Collector—from
            sub-millisecond credential masking to incremental OpenAPI synthesis.
          </p>
        </div>

        <div className="mt-12 grid grid-cols-1 gap-8 lg:grid-cols-12">
          <div className="space-y-2 lg:col-span-4">
            {TABS.map(({ id, label, icon: Icon }) => {
              const active = id === activeTab
              return (
                <button
                  key={id}
                  onClick={() => setActiveTab(id)}
                  className={`flex w-full items-center gap-3 rounded-xl border px-4 py-4 text-left transition ${
                    active
                      ? 'border-zinc-950 bg-zinc-950 text-white'
                      : 'border-zinc-200 bg-[#fafaf9] text-zinc-700 hover:border-zinc-300 hover:text-zinc-950'
                  }`}
                >
                  <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-white' : 'text-zinc-500'}`} />
                  <span className="text-sm font-medium">{label}</span>
                </button>
              )
            })}
          </div>

          <div className="overflow-hidden rounded-2xl border border-zinc-800 bg-[#0b0c0e] text-zinc-100 lg:col-span-8">
            {activeTab === 'secrets' && (
              <div className="p-6 sm:p-8">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-4">
                  <span className="font-mono text-xs text-zinc-300">
                    PayloadInspector · Regex + Shannon Entropy + Luhn
                  </span>
                  <span className="rounded bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] text-rose-300">
                    3 FINDINGS MASKED
                  </span>
                </div>

                <div className="mt-6 grid grid-cols-1 gap-5 md:grid-cols-2">
                  <div>
                    <div className="text-xs font-medium text-zinc-400">
                      Captured Raw Response (Discarded In-Memory)
                    </div>
                    <pre className="mt-2 overflow-x-auto rounded-lg border border-zinc-800 bg-[#060708] p-4 font-mono text-xs leading-relaxed text-zinc-300">{`{
  "service": "billing-vault",
  "stripeKey": "sk_live_dummy_sample_998124",
  "opsEmail": "ops-admin@company.dev",
  "token": "Xy9Km2Qp7Zr4Wt8Vb3Nc6Df1"
}`}</pre>
                  </div>

                  <div>
                    <div className="text-xs font-medium text-zinc-400">
                      Collector Alert Output (Stored Safely)
                    </div>
                    <div className="mt-2 space-y-2.5">
                      <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs">
                        <div className="flex justify-between font-mono text-[11px] text-rose-300">
                          <span>CRITICAL · SECRET_LEAK</span>
                          <span>Stripe API Key</span>
                        </div>
                        <div className="mt-1 font-mono text-zinc-200">sk_liv**************8124</div>
                      </div>
                      <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs">
                        <div className="flex justify-between font-mono text-[11px] text-amber-300">
                          <span>HIGH · ENTROPY &gt; 4.3</span>
                          <span>High-Entropy Secret</span>
                        </div>
                        <div className="mt-1 font-mono text-zinc-200">Xy9K****************c6Df</div>
                      </div>
                      <div className="rounded-lg border border-zinc-700 bg-zinc-900 p-3 text-xs">
                        <div className="flex justify-between font-mono text-[11px] text-zinc-400">
                          <span>MEDIUM · PII_LEAK</span>
                          <span>Email Address</span>
                        </div>
                        <div className="mt-1 font-mono text-zinc-200">op*******************.dev</div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {activeTab === 'openapi' && (
              <div className="p-6 sm:p-8">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-4">
                  <span className="font-mono text-xs text-zinc-300">
                    SchemaAccumulator · Status & Media-Type Partitioned
                  </span>
                  <span className="rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                    43,803 MERGES / SEC
                  </span>
                </div>

                <div className="mt-6 grid grid-cols-1 gap-5 md:grid-cols-2">
                  <div className="space-y-3">
                    <div className="text-xs font-medium text-zinc-400">
                      Observed Traffic Sequence
                    </div>
                    <pre className="rounded-lg border border-zinc-800 bg-[#060708] p-3 font-mono text-[11px] text-zinc-300">{`[200] {"id": 1, "note": "alpha"}
[200] {"id": 2, "discount": 5.5}
[404] {"error": "NOT_FOUND", "code": 404}
[200 TRUNCATED] {"id": 3, "part...  -> IGNORED`}</pre>
                    <p className="text-xs leading-relaxed text-zinc-400">
                      Fields present in 100% of clean observations stay{' '}
                      <code className="text-zinc-200">required</code>; optional fields widen cleanly
                      while truncated bodies never corrupt contracts.
                    </p>
                  </div>

                  <div>
                    <div className="text-xs font-medium text-zinc-400">
                      Merged OpenAPI 3.1 Output
                    </div>
                    <pre className="mt-2 overflow-x-auto rounded-lg border border-zinc-800 bg-[#060708] p-4 font-mono text-[11px] leading-relaxed text-zinc-200">{`"responses": {
  "200": {
    "content": { "application/json": { "schema": {
      "type": "object",
      "required": ["id"],
      "properties": {
        "id": { "type": "integer" },
        "note": { "type": "string" },
        "discount": { "type": "number" }
      }
    }}}
  },
  "404": { ... }
}`}</pre>
                  </div>
                </div>
              </div>
            )}

            {activeTab === 'drift' && (
              <div className="p-6 sm:p-8">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-4">
                  <span className="font-mono text-xs text-zinc-300">
                    Contract Evaluator · Committed Spec vs. Live Runtime
                  </span>
                  <span className="rounded bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] text-amber-300">
                    CI GATE FAILED
                  </span>
                </div>

                <div className="mt-6 space-y-4">
                  <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4">
                    <div className="font-mono text-xs font-semibold text-rose-300">
                      + SHADOW ENDPOINT DISCOVERED: GET /api/v1/internal/dump
                    </div>
                    <p className="mt-1 text-xs text-zinc-300">
                      Route handled 12 live HTTP 200 responses during integration tests, absent from
                      committed <code className="text-zinc-100">openapi.json</code>.
                    </p>
                  </div>

                  <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-4">
                    <div className="font-mono text-xs font-semibold text-amber-300">
                      ~ UNDECLARED ERROR ENVELOPE: GET /api/v1/items/{'{id}'} [HTTP 500]
                    </div>
                    <p className="mt-1 text-xs text-zinc-300">
                      Committed contract only declared <code className="text-zinc-100">200</code>.
                      Runtime observed <code className="text-zinc-100">@ControllerAdvice</code> JSON
                      error body <code className="text-zinc-100">{'{ error, code, retryable }'}</code>.
                    </p>
                  </div>
                </div>
              </div>
            )}

            {activeTab === 'buffer' && (
              <div className="p-6 sm:p-8">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-4">
                  <span className="font-mono text-xs text-zinc-300">
                    Lock-Free Bounded Ring Buffer (Capacity: 16,384 slots)
                  </span>
                  <span className="rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                    HOST THREAD DELAY: 0.00ms
                  </span>
                </div>

                <div className="mt-6 space-y-6">
                  <div>
                    <div className="flex justify-between text-xs">
                      <span className="text-zinc-400">Simulate Concurrent Telemetry Burst</span>
                      <span className="font-mono tabular-nums text-zinc-100">
                        {burstLoad.toLocaleString()} events / window
                      </span>
                    </div>
                    <input
                      type="range"
                      min={1000}
                      max={30000}
                      step={500}
                      value={burstLoad}
                      onChange={(e) => setBurstLoad(Number(e.target.value))}
                      className="mt-3 w-full accent-zinc-100"
                    />
                  </div>

                  <div className="grid grid-cols-3 gap-4 border-t border-zinc-800 pt-5 text-xs">
                    <div>
                      <div className="text-zinc-500">Queued Safely</div>
                      <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-white">
                        {retained.toLocaleString()}
                      </div>
                    </div>
                    <div>
                      <div className="text-zinc-500">Dropped via Atomic CAS</div>
                      <div
                        className={`mt-1 font-mono text-xl font-semibold tabular-nums ${
                          dropped > 0 ? 'text-amber-300' : 'text-zinc-300'
                        }`}
                      >
                        {dropped.toLocaleString()}
                      </div>
                    </div>
                    <div>
                      <div className="text-zinc-500">Host Blocking</div>
                      <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-emerald-400">
                        Never
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  )
}
