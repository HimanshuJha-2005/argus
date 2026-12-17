import { useState } from 'react'
import { Layers, Database, Send, Server } from 'lucide-react'
import { CopyButton } from './CopyButton'

export type CodeTab = 'java' | 'python' | 'minimal' | 'ci'

const SNIPPETS: Record<CodeTab, { title: string; subtitle: string; filename: string; code: string }> = {
  java: {
    title: 'Java 21 Runtime Sensor',
    subtitle: 'Instruments Spring MVC DispatcherServlet without editing controller source.',
    filename: 'terminal',
    code: `java -javaagent:argus-agent/target/argus-agent-0.1.0-SNAPSHOT.jar \\
     -Dargus.collector.url=http://127.0.0.1:4319/v1/telemetry \\
     -jar target/your-spring-service.jar`,
  },
  python: {
    title: 'Python Runtime Sensor',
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
    title: 'Metadata-only privacy mode',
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
    title: 'OpenAPI verification',
    subtitle: 'Compare synthesized runtime OpenAPI 3.1 output before merging pull requests.',
    filename: 'ci-check.sh',
    code: `# Export synthesized OpenAPI 3.1 spec after integration tests finish
curl -s http://127.0.0.1:4319/v1/openapi.json -o target/argus/openapi.json`,
  },
}

const collector = 'python -m uvicorn argus_python.collector:app --host 127.0.0.1 --port 4319'
const labels = { java: 'Java', python: 'Python', minimal: 'Privacy', ci: 'CI' }

const stages = [
  { name: 'Runtime Sensor', Icon: Layers, detail: 'The Runtime Sensor captures the Route Template and response inside your application.' },
  { name: 'Ring Buffer', Icon: Database, detail: 'The Ring Buffer holds up to 16,384 Telemetry Events. When full, it drops new events without blocking requests.' },
  { name: 'Background flusher', Icon: Send, detail: 'The background flusher sends queued Telemetry Events over loopback, outside the request thread.' },
  { name: 'Local Collector', Icon: Server, detail: 'The local Collector masks sensitive findings and builds an OpenAPI Contract from observed responses.' },
]

export function ArchitectureFlow({ tab, setTab }: { tab: CodeTab, setTab: (tab: CodeTab) => void }) {
  const [stage, setStage] = useState(0)
  const snippet = SNIPPETS[tab]
  return <section id="architecture" className="dark">
    <div className="wrap">
      <h2>Run Argus locally</h2>
      <p>Capture up to 64 KB per body inside your service. Telemetry Events stay on this machine.</p>
      <ol className="flow" aria-label="Local telemetry flow">
        {stages.map(({ name, Icon }, i) =>
          <li key={name}><button aria-label={name + ' stage'} aria-pressed={stage === i} onClick={() => setStage(i)}>
            <Icon size={24} strokeWidth={1.5} aria-hidden="true"/>{name}
          </button></li>
        )}
      </ol>
      <p role="status" className="stage-detail"><span key={stage}>{stages[stage].detail}</span></p>
      <h3>1. Start the Collector</h3>
      <p>Run this in the Argus Python environment. Leave it running in a separate terminal.</p>
      <div className="command"><code>{collector}</code><CopyButton label="Copy Collector command" value={collector}/></div>
      <h3>2. Attach a Runtime Sensor</h3>
      <div className="switches">{(Object.keys(labels) as CodeTab[]).map(key =>
        <button key={key} aria-pressed={tab === key} onClick={() => setTab(key)}>{labels[key]}</button>)}</div>
      <div key={tab} className="snippet">
        <h3>{snippet.title}</h3><p>{snippet.subtitle}</p>
        <div className="command"><code>{snippet.filename}</code><CopyButton label="Copy snippet" value={snippet.code}/></div>
        <pre>{snippet.code}</pre>
      </div>
    </div>
  </section>
}
