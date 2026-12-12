import { useState } from 'react'
import { Check, Copy } from 'lucide-react'

type CodeTab = 'java' | 'python' | 'minimal' | 'ci'

const SNIPPETS: Record<CodeTab, { title: string; subtitle: string; filename: string; code: string }> = {
  java: {
    title: 'Java 21 ByteBuddy Agent',
    subtitle: 'Instruments Spring MVC DispatcherServlet without editing controller source.',
    filename: 'terminal',
    code: `java -javaagent:argus-agent/target/argus-agent-0.1.0-SNAPSHOT.jar \\
     -Dargus.collector.url=http://127.0.0.1:4319/v1/telemetry \\
     -jar target/your-spring-service.jar`,
  },
  python: {
    title: 'Python FastAPI / ASGI Sensor',
    subtitle: 'Pure ASGI 3.0 middleware supporting streaming and nested routers.',
    filename: 'main.py',
    code: `from fastapi import FastAPI
from argus_python import ArgusASGIMiddleware

app = FastAPI()
app.add_middleware(
    ArgusASGIMiddleware,
    service_name="orders-service",
    collector_url="http://127.0.0.1:4319/v1/telemetry",
)`,
  },
  minimal: {
    title: 'Metadata-Only Privacy Mode',
    subtitle: 'Drops all request/response bodies and hashes principal IDs in-process.',
    filename: 'privacy.py',
    code: `from argus_python import ArgusASGIMiddleware, PrivacyPolicy, SensorConfig

app.add_middleware(
    ArgusASGIMiddleware,
    config=SensorConfig(
        service_name="billing-api",
        privacy=PrivacyPolicy.minimal(),
    ),
)`,
  },
  ci: {
    title: 'Local Collector & OpenAPI Verification',
    subtitle: 'Compare synthesized runtime OpenAPI 3.1 output before merging pull requests.',
    filename: 'ci-check.sh',
    code: `# Start isolated loopback Collector on 127.0.0.1:4319
uvicorn argus_python.collector:app --host 127.0.0.1 --port 4319

# Export synthesized OpenAPI 3.1 spec after integration tests finish
curl -s http://127.0.0.1:4319/v1/openapi.json -o target/argus/openapi.json`,
  },
}

export function ArchitectureFlow() {
  const [tab, setTab] = useState<CodeTab>('java')
  const [copied, setCopied] = useState(false)

  const snippet = SNIPPETS[tab]

  const handleCopy = async () => {
    await navigator.clipboard.writeText(snippet.code)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  return (
    <section id="architecture" className="border-t border-zinc-200 bg-[#0b0c0e] py-28 text-zinc-100">
      <div className="mx-auto max-w-6xl px-6">
        <div className="grid grid-cols-1 gap-12 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <h2 className="font-display text-3xl font-bold leading-tight tracking-[-0.03em] text-white sm:text-4xl">
              Zero proxy hops. Local loopback from end to end.
            </h2>
            <p className="mt-4 text-sm leading-relaxed text-zinc-400">
              Sensors execute inside the JVM or ASGI process, cap bodies at 64 KB, drop excess
              telemetry safely via atomic CAS counters, and export asynchronously over local
              loopback.
            </p>

            <div className="mt-8 space-y-3 border-t border-zinc-800 pt-6 text-xs">
              <div className="flex items-center justify-between text-zinc-300">
                <span>1. Bytecode / ASGI Capture</span>
                <span className="font-mono text-zinc-500">~45 µs / req</span>
              </div>
              <div className="flex items-center justify-between text-zinc-300">
                <span>2. Bounded 16,384-Slot Buffer</span>
                <span className="font-mono text-zinc-500">Zero Thread Block</span>
              </div>
              <div className="flex items-center justify-between text-zinc-300">
                <span>3. Secret, PII & Entropy Pass</span>
                <span className="font-mono text-zinc-500">&lt; 1ms Masked</span>
              </div>
              <div className="flex items-center justify-between text-zinc-300">
                <span>4. Status-Partitioned OpenAPI 3.1</span>
                <span className="font-mono text-zinc-500">127.0.0.1:4319</span>
              </div>
            </div>
          </div>

          <div className="lg:col-span-7">
            <div className="overflow-hidden rounded-2xl border border-zinc-800 bg-[#111216]">
              <div className="flex flex-wrap gap-1 border-b border-zinc-800 p-2 text-xs">
                {(Object.keys(SNIPPETS) as CodeTab[]).map((key) => (
                  <button
                    key={key}
                    onClick={() => setTab(key)}
                    className={`rounded-lg px-3 py-2 font-medium transition ${
                      tab === key
                        ? 'bg-zinc-100 text-zinc-950'
                        : 'text-zinc-400 hover:text-zinc-100'
                    }`}
                  >
                    {SNIPPETS[key].title}
                  </button>
                ))}
              </div>

              <div className="flex items-center justify-between border-b border-zinc-800/80 px-5 py-3 text-xs text-zinc-400">
                <span>{snippet.subtitle}</span>
                <button
                  onClick={() => void handleCopy()}
                  className="inline-flex shrink-0 items-center gap-1.5 text-zinc-300 hover:text-white"
                >
                  {copied ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copied ? 'Copied' : snippet.filename}
                </button>
              </div>

              <pre className="overflow-x-auto p-6 font-mono text-xs leading-relaxed text-zinc-200">
                {snippet.code}
              </pre>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
