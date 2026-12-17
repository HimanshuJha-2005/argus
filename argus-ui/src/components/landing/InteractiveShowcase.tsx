import { useState } from 'react'

const tabs = ['Secret detection', 'OpenAPI 3.1', 'Contract comparison', 'Ring Buffer']

const findings = [
  { field: 'stripeKey', label: 'Stripe key', sample: 'sk_live_dummy_sample_998124', masked: 'sk_liv****8124',
    detail: 'The prefix identifies the key type. The last four characters help you locate it.' },
  { field: 'opsEmail', label: 'Email address', sample: 'ops-admin@company.dev', masked: 'o***@company.dev',
    detail: 'The domain stays visible while masking hides most of the mailbox name.' },
  { field: 'token', label: 'Token', sample: 'Xy9Km2Qp7Zr4Wt8Vb3Nc6Df1', masked: 'Xy9K****6Df1',
    detail: 'The first and last four characters help you match the token without exposing the full value.' },
]

export function InteractiveShowcase() {
  const [active, setActiveTab] = useState(0)
  const [selected, inspect] = useState(0)
  return <section id="platform">
    <div className="wrap">
      <h2>Inside a Telemetry Event</h2>
      <div className="workbench dark">
        <div className="switches">{tabs.map((tab, id) =>
          <button key={tab} aria-pressed={id === active} onClick={() => setActiveTab(id)}>{tab}</button>
        )}</div>
        {active === 0 && <div className="panes">
          <div><h3>Sample response</h3>
            <pre>{'{\n  "service": "billing-vault",\n'}
              {findings.map(({field, sample}, i) => {
                const line = `  "${field}": "${sample}"${i < findings.length - 1 ? ',' : ''}\n`
                return selected === i ? <mark key={field}>{line}</mark> : <span key={field}>{line}</span>
              })}{'}'}</pre>
            <p>Argus checks patterns, entropy and Luhn checksums locally, then discards the raw response.</p>
          </div>
          <div><h3>Masked findings in the Collector</h3>
            <div className="findings">{findings.map(({label, field, masked}, i) =>
              <button key={field} aria-pressed={i === selected} aria-label={'Inspect ' + label.toLowerCase()}
                aria-description={masked} onClick={() => inspect(i)}>
                {label}<code>{masked}</code>
              </button>)}</div>
            <p role="status"><span key={selected}>{findings[selected].detail}</span></p>
          </div>
        </div>}
        {active === 1 && <div className="panes">
          <div><h3>Sample responses</h3><pre>{`200  {"id": 1, "note": "alpha"}
200  {"id": 2, "discount": 5.5}
404  {"error": "NOT_FOUND", "code": 404}
200  {"id": 3, "part...`}</pre>
            <p>Argus excludes the truncated response and groups the rest by status and media type.</p></div>
          <div><h3>OpenAPI schema for HTTP 200</h3><pre><b>type</b>: object{'\n'}<b>required</b>: [id]{'\n'}<b>properties</b>:{'\n  '}id: {'{type: integer}'}{'\n  '}note: {'{type: string}'}{'\n  '}discount: {'{type: number}'}</pre></div>
        </div>}
        {active === 2 && <div className="panes">
          <div><h3>Committed Contract</h3><pre>{'  GET /api/v1/items/{id}\n    200 OK'}</pre><p>The Contract only declares a successful response.</p></div>
          <div><h3>Example integration test</h3><pre>{'  GET /api/v1/items/{id}\n    200 OK\n'}<em>{'+   500 { error, code, retryable }\n+ GET /api/v1/internal/dump'}</em></pre><p>CI flags Contract Drift and a Shadow Endpoint.</p></div>
        </div>}
        {active === 3 && <div className="panes">
          <div><h3>16,384 slots</h3><p>The Runtime Sensor queues Telemetry Events in a bounded Ring Buffer. A background flusher sends them to the local Collector.</p></div>
          <div><h3>When the buffer fills</h3><p>The Runtime Sensor drops excess Telemetry Events and counts them. The request thread continues without waiting for space.</p></div>
        </div>}
      </div>
    </div>
  </section>
}
